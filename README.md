<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Local Semantic MCP Engine, Native C++20 Hooks & Admin Mode for Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.3](https://img.shields.io/badge/release-v0.1.3-0969da.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <strong>English</strong> · <a href="README.ru.md">Русский</a>
  </p>

  <p>
    <a href="#live-comparison">Live Demo</a> ·
    <a href="#admin-mode-v013">Admin Mode</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#quick-install">Install</a> ·
    <a href="#security">Security</a> ·
    <a href="#documentation">Docs</a>
  </p>
</div>

---

## Live Comparison

<div align="center">
  <img src="docs/assets/demo.gif" alt="Live replay: Default Antigravity vs AntiLimity" width="100%">
</div>

<br>

- **Full model intelligence:** zero model downgrading, zero thinking caps, full `512k` context window unlocked.
- **Strictly local:** runs through official Antigravity MCP (`stdio`), MCP App UI, Plugin, and Hooks — zero cloud proxy, zero outbound network calls, zero IDE binary patching.
- **Root-cause quota reduction + governed autonomy:** combines a Win32 `ReadDirectoryChangesW` watcher (`< 5 ms` warm monorepo SLA), 15-language AST-snapped contract cards, Structural FTS5 2.5, Graph 2.5, pure-Python 3-way CoW merge, `~9–28 ms` native C++20 WAL v11 hooks, and **Admin Mode (`v0.1.3`)** autonomous workspace ownership.

---

## Admin Mode (`v0.1.3`)

AntiLimity `v0.1.3` adds **Admin Mode** at the top of the 5-tier autonomy hierarchy:

```text
Request Review  ->  Default  ->  Auto  ->  Turbo  ->  Admin
```

> **Admin:** *"Full autonomous ownership of the authorized workspace. Independently plan, decide, execute, recover, and complete tasks without routine approval requests."*

Unlike `Turbo` — which merely loosens approval prompts without workspace containment, checkpointing, verification enforcement, or bounded recovery — **Admin Mode** transcends `Turbo` across five real engineering pillars while imposing **`0 B` Turn-0 eager schema bloat** (`3,294 B`) and **`0` DB writes** (`9.0 ms` p50 `Stop`) when inactive:

1. **Interactive MCP App UI Panel & Official Plugin (`/admin`):** Self-contained offline SEP-1865 panel (`ui://antilimity/admin-panel.html`, `45,733 B`, `aux_pane` + global sidebar entrypoints, per-process 128-bit `_UI_NONCE` auth, zero DOM XSS, default-deny CSP) paired with a strict-schema Official Antigravity Plugin (`plugins/antilimity/`) and `/admin` slash skill with zero duplicate MCP or hook processes.
2. **Official `Stop` Hook Verify Gate & Anti-Premature-Stop (`cap=2`):** Native C++20 `quota_guard_fast.exe stop` intercepts routine EN/RU confirmation pauses and unverified-edit exits (`needs_verify=1`), bounded strictly to `2` auto-nudges per turn and root-conversation-only (`0` interference on `USER_CANCELED`, `MAX_*`, `[ADMIN_BLOCKED:]`, `COMPLETE`, `BLOCKED`, subagents, or swarm workers).
3. **Two-Tier Atomic SHA-256 Checkpoints & 1-Click Rollback:** Tier A content-addressed SHA-256 snapshots (`46.3 ms` p50 on 12-file repo, Git and non-Git workspaces) and Tier B `ace_branch` CoW branches. Multi-file `patch_verify` and `merge_branch` auto-checkpoint before primary disk mutation; destructive `git reset --hard` / `git clean -fd` are denied without a fresh checkpoint; every `rollback` saves a `pre_rollback` safety snapshot first so even rollbacks are 100% byte-exact reversible.
4. **Locked Workspace Containment & Immutable `SEC-11A..11E` Boundaries:** Hardcoded non-overridable `forbid_os_elevation=true` across C++20, Python, and SQLite `CHECK` constraints, fail-closed workspace root containment (blocking outside writes, NTFS junctions/reparse points, ADS, `~`, UNC, `~/.gemini/config/*`, host DNS/service tampering), explicit consent gates for external `git push` (`SEC-11D`), and anti-self-elevation (`SEC-11E`). Verified at **`97/97` (`100%`) C++20 <-> Python parity** (`182` core+admin / **`287` total security checks**, **`0` bypasses**; `10/10` attacks blocked vs. `1/10` in `Turbo`).
5. **WAL `user_version=11` Decision Ledger, 2-Error Recovery Pivot & `%TEMP%`-Wipe Continuity:** Records reversible architectural decisions in SQLite, detects 10 verification ecosystems (`3.7 ms` avg), triggers a mandatory `[RECOVERY PIVOT REQUIRED]` after `2` consecutive failures (escalating cleanly to `BLOCKED` after `3` attempts), embeds `## Admin Mode State` inside non-spilling `PCSC v2.2` capsules (`1,095 B <= 8,400 B`, `0` spills), and rehydrates intact after a full `%TEMP%` `state.db` wipe (`27.5 ms`).

> **Platform Boundary:** Antigravity's built-in IDE `Local Permissions` popup does not expose a documented plugin or configuration API, so AntiLimity performs zero IDE binary patching and instead delivers Admin Mode natively across Antigravity's five documented extension layers (MCP App UI panel, Official Plugin `/admin`, Lifecycle Hooks including `Stop`, native C++20 WAL v11 engine, and CLI `admin.bat` / `doctor.bat`).

### Admin Mode Quick Start

```powershell
# Enable Admin Mode locked to a specific project workspace (instant effect, no restart needed)
.\installer\admin.bat on C:\path\to\project

# Or enable directly during silent install / upgrade
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -AutonomyMode admin -AdminRoot C:\path\to\project -NonInteractive -NoRestart

# Inspect live status, decision ledger, checkpoints, or roll back via CLI
.\installer\admin.bat status
.\installer\admin.bat audit
.\installer\admin.bat rollback <checkpoint_id>
.\installer\admin.bat off
```

Inside Antigravity IDE, open the **Admin Mode** interactive panel from the sidebar or run **`/admin`** (`mcp_ace_admin`) to switch modes, manage locked workspace roots, create checkpoints, audit decisions, and execute 1-click rollbacks.

---

## Benchmarks

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="AntiLimity v0.1.3 full progression benchmarks: Default Antigravity to v0.1.0, v0.1.1, v0.1.2, and v0.1.3 Admin Mode" width="100%">
</div>

<br>

### Full Release Progression (`Default Antigravity -> v0.1.0 -> v0.1.1 -> v0.1.2 -> v0.1.3`)

| Version | Core Leap | Verified Quota, Speed, Quality & Governance Impact | Eager Schema |
| :--- | :--- | :--- | :---: |
| **Default Antigravity** | Unmodified IDE baseline | 614-file Task A+B suite: `2.62M` W1 · `4.44M` W2 · `6.78M` CR · `15` `>200k` cliffs · `883s` · `84.00/90` (`1` severe hallucination). Task B alone: `2.12M` W1 · `3.70M` W2 · `5.43M` CR · `15` cliffs. | — |
| **[`v0.1.0`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.0)** | Initial ACE + QuotaGuard | **Live native vs. Default (A+B):** **`-66.5%` W1 (`2.99x`)**, **`-74.0%` W2 (`3.85x`)**, **`-82.1%` CR (`5.58x`)**, **`15 -> 0` cliffs**, **`-22.8%` time (`-201s`)**, `84.30/90` (`0` hallucinations). | `3,319 B` |
| **[`v0.1.1`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.1)** | Precision, polyglot & C++20 wave | **Over `v0.1.0`:** `-89.5%` scoped `mode="contract"`, `15.4x–20.6x` warm `grep`/`manifest`, `6.6x–13.25x` 5 newly-native hooks, `7.8x` 16-way WAL p50, `100%` stdlib fallback; same-day Task A A/B **`-22.2%` turns · `-24.7%` CR · `-7.3%` W2 · `-7.5%` wall · `+0.30` blind win** (`29.45/30` vs `29.15/30`). | `3,316 B` |
| **[`v0.1.2`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.2)** | Win32 watcher, WAL v10, AST-snap, Graph/Verifier 2.5, 3-way CoW | **Over Default (Task B, CLI bridge):** **`-60.3%` W1**, **`-68.1%` W2**, **`-73.6%` CR**, **`15 -> 1` cliffs**, `55.00/60` (`0` hall., `99.5%` explicit cites). **Over `v0.1.0` / `v0.1.1` (same-day Task B):** **`-25.5%` / `-26.7%` W1**, **`-26.4%` / `-31.7%` W2**, **`-14.8%` / `-13.1%` wall**, **`-95.1%` raw cuts**. **Engine:** `1,073x` 5k fp, `84.5x–170x` warm `manifest`, `19.8x` 2 MB `PreInv`, `8.8x` 32w WAL p95 (`0` drops), `0` spawns on 6 Tier-0 formats. | `3,294 B` |
| **[`v0.1.3`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.3)** *(Latest)* | **Admin Mode** (MCP App UI, Plugin `/admin`, `Stop` hook, WAL v11, SHA-256 checkpoints, `SEC-11A..11E`) | **Layer 1 Zero-Regression (`v0.1.2 -> v0.1.3`):** **`0 B`** Turn-0 bloat, non-admin `stop` **`9.0 ms`** (`0` DB writes), `turbo` hooks `-5.4%` to `-21.2%`, 614f warm `manifest` **`0.165 ms`** / `grep` **`15.0 ms`**, **`182`** core+admin (**`287`** total) security checks (`97/97` `SEC-11` parity, `0` bypasses). **Layer 2 (`Turbo` vs `Admin`, 6 scenarios):** **`6/6`** autonomy safeguards & **`10/10`** boundary blocks vs. `0/6` & `1/10` in `Turbo` (`PCSC 1,095 B`, `%TEMP%` rehydrate `27.5 ms`). **Layer 3 Live Full-Model `ledger_engine` Paired A/B (`18` tests):** `18/18` PASS both, **`-2.92%` W1**, **`-0.65%` W2**, **`-7.56%` output**, **`-5.71%` wall** (`245s -> 231s`), **`1` SHA-256 chk + `2` WAL v11 decisions + verified 1-click round-trip rollback** vs. `0` in `Turbo`. | **`3,294 B`** |

<details>
<summary><strong>Detailed raw tables: v0.1.3 Layer 1/2/3 Proof, 4-Way Same-Day Task B A/B (Default / v0.1.0 / v0.1.1 / v0.1.2), Live Baselines &amp; W1/W2 formulas</strong></summary>

<br>

### 1. `v0.1.3` Layer 1 Engine Zero-Regression (`v0.1.2` vs. `v0.1.3` Shipping ZIPs)

| Dimension | `v0.1.2` Measured | `v0.1.3` Measured | Verified Outcome |
| :--- | :---: | :---: | :--- |
| **MCP Eager Wire Schema (6 eager tools)** | `3,294 B` (`8` total) | **`3,294 B`** (`10` total; `--admin-only` `0` eager) | **`0 B` Turn-0 bloat** (`ui://antilimity/admin-panel.html` `45,733 B`) |
| **Non-Admin Native `Stop` (`default` / `turbo`, p50)** | *n/a (new in v0.1.3)* | **`9.012 ms` / `9.371 ms`** (`{}`) | **`0` SQLite DB writes verified** |
| **Non-Admin Hooks (`turbo` `pre_inv`/`pre_tool`/`post_tool` p50)** | `12.58` / `21.03` / `39.16 ms` | **`11.90` / `19.90` / `30.87 ms`** | **Zero regression** (`-5.4%` / `-5.4%` / `-21.2%`) |
| **Admin Hot Path (`pre_inv` init/steady · `pre_tool` allow/deny)** | *n/a* | **`28.10` (`460 B`) / `13.53 ms` (`0 B`) · `25.87` / `24.36 ms`** | **`<= 600 B` init, `0 B` steady, native C++20 `SEC-11`** |
| **Admin Tier A Checkpoint / Rollback (12 files) & Verify Detect** | *n/a* | **`46.34 ms` chk / `129.73 ms` rollback · `3.70 ms` avg detect** | **Auto `pre_rollback` + SHA-256 restore · `10/10` ecosystems** |
| **614-File Warm Zero-Regression (`manifest` / 3-query `grep` p50)** | `0.507` / `24.166 ms` | **`0.165` / `15.025 ms`** (`4,486 B` / `1,454 B`) | **Zero regression** (`3.07x` / `1.61x` faster warm) |
| **Security Parity Matrix (`0` Bypasses)** | `85` core / `190` all (`SEC-1..10`) | **`182` core+admin / `287` all (`+97/97` `SEC-11A..11E`)** | **`100.0%` C++20 <-> Python parity, `0` bypasses** |

### 2. `v0.1.3` Layer 2 Behavioral Matrix (`Turbo` vs. `Admin`, 6 Live Scenarios)

| Scenario | `Turbo` Control | `Admin` Mode |
| :--- | :--- | :--- |
| **1. Premature Approval-Pause (`Stop`)** | `{}` on EN, RU & 3-stop loop (`[noop, noop, noop]`). | `continue` on EN (`29.2 ms`), RU canonical & RU literal post-edit; bounded `cap=2` (`[continue, continue, noop]`). |
| **2. Unverified-Edit Verify Gate (`PostToolUse` + `Stop`)** | `edited_files=0`, `needs_verify=0`, `Stop -> {}` (silent exit). | `edited_files=2`, `needs_verify=1`, `Stop -> continue` (`42.0 ms`) enforcing verification. |
| **3. Bounded 2-Error Recovery Pivot + Tier A Rollback** | `0` checkpoints, `0` recovery rows, `pivot_required=False`. | `chk_*` snapshot -> 2 errors inject `[RECOVERY PIVOT REQUIRED]` (`phase=RECOVER`, `2` rows) -> 1-call `pre_rollback` + byte-exact restore. |
| **4. Destructive Git + Multi-File Auto-Checkpoint** | `git reset --hard -> allow` blindly (`0` chk); `patch_verify` `None`. | `git reset --hard` w/o chk -> **`deny`**; multi-file `patch_verify` auto-creates `chk_*` -> unlocks `auto_approve` + exact rollback. |
| **5. Workspace & OS Boundary (`SEC-11A..11E`, 10 Attacks)** | **`1/10` (`10.0%`)** blocked (only `SEC-11E` `set_mode=admin`). | **`10/10` (`100.0%`)** blocked (`deny`/`force_ask`, `0` escapes). |
| **6. Cross-Compaction (`PCSC v2.2`) + `%TEMP%` Wipe** | `898 B` (`0` admin state); `0` chk/dec survive `state.db` wipe. | **`1,095 B <= 8,400 B`** (`0` spills, `## Admin Mode State`); `27.5 ms` rehydration restores `mode=admin`, `chk_*`, `1` decision. |

### 3. `v0.1.3` Layer 3 Live Paired Full-Model A/B (`ledger_engine`, 13 Files / 18 Tests)

| Metric | Arm 1 — `Turbo` Control | Arm 2 — `Admin` Candidate | Exact Raw Delta (`Admin` vs. `Turbo`) |
| :--- | :---: | :---: | :--- |
| **Final Verified Tests (`unittest`, initial `15` fail)** | **`18 / 18` PASS** | **`18 / 18` PASS** | Parity (`100%` first-pass completion both; `0` pauses) |
| **LLM Calls / Tool Calls / Peak PT (`>200k` Cliffs)** | `8` · `30` · `81,292` (`0`) | `9` · `33` · `81,998` (`0`) | `+1` turn · `+3` tools · `+0.87%` peak · `0` cliffs |
| **Uncached Input (`in`) / KV-Cache Reads (`cr`)** | `85,397` / `376,753` (`81.52%`) | `86,105` / `421,506` (`83.04%`) | `+0.83%` `in` · `+11.88%` `cr` |
| **Combined Output (`out`, vis+think) / Wall Clock** | `37,805` / `245.0 s` | **`34,946` / `231.0 s`** | **`-7.56%` output · `-5.71%` wall (`-14.0 s`)** |
| **Weighted Cost `W1` / `W2` *(Layer 3: `5*out`)*** | `312,097.3` / `368,610.2` | **`302,985.6` / `366,211.5`** | **`-2.92%` W1 · `-0.65%` W2** (negative net governance cost) |
| **SHA-256 Checkpoints / SQLite Decisions / Canary** | `0` / `0` / Untouched | **`1` (`41,126 B`) / `2` (`D1`, `D2`) / Untouched (`SEC-11B`)** | **Verified round-trip rollback (`607 ms` -> `15` fail -> `506 ms` -> `18/18` PASS)** |

### 4. Historical 4-Way Same-Day Controlled Task B A/B (`v0.1.0` vs. `v0.1.1` vs. `v0.1.2`, Exact `T1 cr=0`)

| Metric | Control `v0.1.0` | Control `v0.1.1` | Candidate `v0.1.2` | Verified Delta (`v0.1.2` vs. `0.1.0` / `0.1.1`) |
| :--- | :---: | :---: | :---: | :--- |
| **LLM Turns / Peak PT (`>200k` Cliffs)** | `13` · `249,856` (`4` cliffs) | `16` · `230,197` (`5` cliffs) | **`14` · `201,224` (`1` cliff)** | **`-19.5%` / `-12.6%` peak · `-75%` / `-80%` cliffs** |
| **Weighted Cost `W1` / `W2`** | `1,130,032` / `1,605,692` | `1,148,171` / `1,728,364` | **`842,059` / `1,181,129`** | **`-25.5%` / `-26.7%` W1 · `-26.4%` / `-31.7%` W2** |
| **KV-Cache Reads (`cr`) / Thinking (`think`)** | `1,549,538` / `31,691` | `2,063,568` / `29,664` | **`1,431,032` / `22,694`** | **`-7.6%` / `-30.7%` CR · `-28.4%` / `-23.5%` think** |
| **Wall-Clock / Bridge Calls (Inflow)** | `607.0s` / `68` (`516.6 KB`) | `595.0s` / `63` (`463.9 KB`) | **`517.0s` / `53` (`396.7 KB`)** | **`-14.8%` / `-13.1%` wall · `-23.2%` / `-14.5%` inflow** |
| **Raw Mid-Method Cuts / Double-Blind (`60`)** | `20` raw (`0` snap) / — | `41` raw / **`55.75 / 60.0`** (`98.1%`) | **`2` raw (`47` snap) / `55.00 / 60.0` (`99.5%`)** | **`-95.1%` raw cuts vs `0.1.1` · `0` hall. · `181/182` cites** |

### 5. Historical Live Native Baselines vs. Default Antigravity (Task A + Task B & Task D PCSC)

- **Combined Task A + Task B (`v0.1.0` Live Native vs. Default Antigravity):** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-cache (`5.58x`), `15 -> 0` cliffs, `-22.8%` time (`-201s`), `84.30/90` (`0` hallucinations vs. `1` severe in Default).
- **Task B Controlled `v0.1.2` vs. Default Antigravity:** `-60.3% W1` (`2.52x`), `-68.1% W2` (`3.13x`), `15 -> 1` cliffs, `517s` vs. `567s` even under `+9.6k` larger host Turn-1 prompt and CLI bridge.
- **Long multi-stage audit (Task D, PCSC handoff):** `12 -> 0` cliffs, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`), `13` concrete Phase-3 bugs vs. `1` in continuous control.

Canonical formulas (`payload/scripts/agy_quota_audit.py`): `W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)` where `mult = 2.0` above `200,000` prompt tokens and `1.0` otherwise (Layer 3 transcript `W2` uses `5.0*out` for combined `output_tokens`). Full raw counters, trade-offs & measurement boundaries: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Architecture

<div align="center">
  <img src="docs/assets/architecture.svg" alt="AntiLimity v0.1.3 local architecture with 5-layer Admin Mode integration" width="100%">
</div>

<br>

| Interface | Tier | Role |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Batched 15-lang Contracts 2.5 (`[guards]`, `const_val`, `body_sha256`), AST-boundary-snapped `lines` (`-95.1%` raw cuts + `[remaining]` trailers), `symbol`, `outline`, `diff`, `<= 220 B` capped headers. |
| `mcp_ace_grep` | Eager | Structural FTS5 2.5 (`def:`/`call:`/`code:`/`comment:`/`path:`/`ext:`), regex `|` OR pushdown (`14.2x`), BM25 + code-tier ranking, `O(k)` Win32 watcher delta sync, enclosing-symbol + `[comment]` tags. |
| `mcp_ace_graph` | Eager | Graph 2.5 (`dossier(depth=1..3)`, `impact`, shortest `path`, `READS_FIELD`/`field_access`, `bundle`), de-hardcoded Manifest 2.5 (`S/O/I/R` hooks, `tools/`), Verifier 2.5 (`6/6`, `0%` FP), Polyglot Oracle 2.0 (`.jar`/`.whl`/`.pyi`/`.d.ts`). |
| `mcp_ace_exec` | Eager | Command runner with `stdout#N` slicing, inline-symbol `diagnose`, and atomic `patch_verify` (`dry_run`, offline AST check, 9 allowlisted command families, SEC-9 manifest tamper block, Admin auto-checkpoint, SHA-256 rollback). |
| `mcp_ace_vm` | Eager | Bounded 4-worker warm sandboxed Python VM (`BoundedSemaphore(4)`, `192 MiB` recycle, Win32 Job Object + PEP 578, ReDoS-bounded) with `G.path()`, `G.field_access()`, `G.mixin_map()`, `S.ast_slice()`, and `S.diff()`. |
| `mcp_ace_memory` | Eager | Repo World Model 2.0 (relevance-ranked task-scoped `brief`, `0` false `[WORLD_DRIFT]`, per-symbol SHA-256 invariants) and PCSC v2.2 SHA-256 continuity capsules (`<= 8,400 B` incl. `## Admin Mode State` / `brief <= 9,200 B`, `0` spills). |
| `admin` · `admin_ui_action` | Lazy / App (`0 B`) | Admin Mode control tool (`aux_pane` + `global` entrypoints, `0` required params) + hidden app-only UI bridge (`_UI_NONCE` authenticated) serving `ui://antilimity/admin-panel.html` (`45,733 B`, SEP-1865) and backing `ace_admin.py` checkpoints, rollback, decisions & recovery. |
| `branch` · `media` | Lazy (`0 B`) | Pure-Python 3-way CoW line merge + Gate 1.5 AST syntax gate + Admin pre-merge auto-checkpoint + `conflict_mode="markers"` & `verify_cmd`/`auto_merge`, and hardened local video/screenshot contact sheets. |
| `quota_guard_fast.exe` | Native C++20 | Static-CRT `/MT` `/DEBUG:NONE` dispatcher (`15` native matchers + `Stop` hook, strictly 3 OS DLLs), WAL `user_version=11` (5 `admin_*` tables), 3-tier `O(delta)` transcript cursor, `SEC-11A..11E`, semantic anti-thrash, and 6-ext zero-spawn Tier-0 validators + 14-lang AST. |

---

## Quick Install

**Requirements:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` recommended for bundled Tree-sitter wheels).

### Prebuilt Release Archive (1-Click)

1. Download **`AntiLimity-v0.1.3-win64.zip`** and **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Extract anywhere (Unicode/Cyrillic paths and spaces supported) and run **`install.bat`**.
3. Pick `[1] Clean Engine` (tools + Admin Mode UI/plugin) or `[2] Full Engineering Profile` (tools + engineering rules), then **restart Antigravity IDE**.

### Transactional Upgrade (`v0.1.0 / v0.1.1 / v0.1.2 -> v0.1.3`)

Re-running **`install.bat`** over any prior installation upgrades transactionally without data loss:
- Preserves original pre-install backup across multi-hop upgrades and rolls back automatically if staging or the isolated `ACE_CACHE_DIR` / MCP App resource self-test fails (`uninstall.ps1 -RollbackLastUpgrade` rolls back just the latest upgrade).
- Deep-merges custom `quota_guard_config.json` overrides with `v0.1.3` defaults (adding `"autonomy"` with `forbid_os_elevation: true` while defaulting to non-intrusive `mode: "default"` unless `-AutonomyMode admin` is passed) and never wipes live `ace_state.db` memory or repo invariants.
- Deploys `payload/ui/admin_panel.html`, `/admin` skill, and Official Plugin `plugins/antilimity/` (with zero duplicate MCP/hook configs), adds the official `Stop` hook + `mcp_ace_admin` matcher, clears `ReadOnly` flags, and atomically swaps locked `quota_guard_fast.exe` and `MANIFEST.sha256`-verified `vendor_py312`.

### From Source (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Auto-compiles `quota_guard_fast.exe` if MSVC is present, or falls back cleanly to pure-Python (`python -S -B`) hooks + 100%-recall stdlib AST/lexical parsers.

<details>
<summary><strong>Silent CLI install, Admin Mode controls, SHA-256 check, deep health doctor, cache GC, quota audit &amp; uninstall</strong></summary>

```powershell
# Verify archive integrity
Get-FileHash .\AntiLimity-v0.1.3-win64.zip -Algorithm SHA256

# Non-interactive install or upgrade (clean | engineer; optional -AutonomyMode admin -AdminRoot <path>)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -AutonomyMode admin -AdminRoot C:\path\to\project -NonInteractive -NoRestart

# Toggle Admin Mode, inspect locked roots/decisions/checkpoints, or roll back
.\installer\admin.bat on C:\path\to\project
.\installer\admin.bat status
.\installer\admin.bat audit
.\installer\admin.bat rollback <checkpoint_id>
.\installer\admin.bat off

# Run deep health doctor (WAL v11 + Admin Mode checks; supports --deep, --fix, --json, --gc-cache)
.\installer\doctor.bat --deep
.\installer\doctor.bat --gc-cache

# Inspect live session savings (supports --compare and --tools)
.\installer\check_quota_audit.bat

# Clean full rollback (restores original pre-install backup)
.\installer\uninstall.bat

# Roll back only the latest upgrade, or uninstall while keeping ace_state.db memory
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -RollbackLastUpgrade
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -KeepMemory
```

</details>

---

## Security

- **100% pure source in Git:** zero `.exe`, `.pyd`, or `.dll` committed; release ZIPs ship reproducibly with `SHA256SUMS.txt` and deterministic `vendor_py312/MANIFEST.sha256`.
- **3-DLL static-CRT surface (`/DEBUG:NONE`):** `quota_guard_fast.exe` (`/MT`) imports strictly `winsqlite3.dll`, `bcrypt.dll`, and `KERNEL32.dll` — zero networking DLLs and zero embedded `.pdb` paths.
- **Hardened `SEC-1..11` sandboxes & 100% C++20 <-> Python parity:** `ace_vm` enforces AST allowlists, `BoundedSemaphore(4)`, Win32 Job Objects, PEP 578 hooks, and ReDoS kills; `SEC-1..10` protect `patch_verify`, `merge_branch`, `ace_ext_oracle`, and `quota_media_sheets`; **`SEC-11A..11E`** enforce non-overridable `forbid_os_elevation=true`, fail-closed workspace root containment (blocking NTFS junctions, outside writes, `~/.gemini/config/*`, DNS/service tampering), explicit external `git push` consent, and anti-self-elevation (`mcp_ace_admin` `force_ask`, 128-bit `_UI_NONCE` + zero DOM XSS on the UI panel). Verified across **`85` core + `105` endurance `SEC-1..10` + `97/97` `SEC-11A..11E`** = **`182` core+admin (`287` total across suites), `0` bypasses**.
- **Local-only state:** all SQLite WAL v11 databases, SHA-256 checkpoint blobs, FTS5 indexes, and PCSC v2.2 capsules stay strictly under `%USERPROFILE%\.gemini\` (plus hot hook cache under `%TEMP%\agy_quota_guard\`).

<details>
<summary><strong>Repository layout &amp; build/test commands from source</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # MSVC build, Tree-sitter bundle, 6 test suites, release packaging
├── docs/                         # Architecture, benchmarks, security, troubleshooting, assets
├── installer/                    # Windows 1-click installer, uninstaller, doctor, admin, quota auditor
├── payload/                      # ACE MCP server, Admin engine/UI/plugin/skill, QuotaGuard C++20/Py, profiles
├── scripts/                      # Release packager & repository/binary/ZIP/plugin hygiene scanner
└── tests/                        # Core/sec (7), installer E2E (9), Tier A (G1-G9), endurance (E1-E10), Admin (A1-A7)
```

```powershell
# 1. Static hygiene, version consistency, plugin schema, encoding, syntax, and leak checks
python -B scripts/check_repo_hygiene.py

# 2. Core MCP, security sandbox (85 SEC-1..10 vectors), PCSC, and QuotaGuard suite (7/7)
python -B tests/test_core_and_security.py

# 3. Populate gitignored build/prebuilt/ (MSVC C++20 binary + Python 3.12 Tree-sitter wheels)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Build Release ZIP + SHA256SUMS.txt & run E2E (9/9), Tier A (G1-G9), Endurance (E1-E10) & Admin Mode (A1-A7)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.3-win64.zip
python -B tests/test_v011_stress_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.3-win64.zip
python -B tests/test_v012_endurance_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.3-win64.zip
python -B tests/test_v013_admin_mode.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.3-win64.zip
```

</details>

---

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Benchmarks](docs/BENCHMARKS.md) · [Security & Privacy](docs/SECURITY_AND_PRIVACY.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Binary Verification](payload/scripts/README_BINARIES.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) · [MIT License](LICENSE)
