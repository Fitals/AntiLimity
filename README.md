<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Local Semantic MCP Engine & Native C++20 Hooks for Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.1](https://img.shields.io/badge/release-v0.1.1-0969da.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <strong>English</strong> · <a href="README.ru.md">Русский</a>
  </p>

  <p>
    <a href="#live-comparison">Live Demo</a> ·
    <a href="#whats-new-in-v011">What's New</a> ·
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
- **Strictly local:** runs through official Antigravity MCP (`stdio`) and Hooks — zero cloud proxy, zero outbound network calls, zero IDE patching.
- **Root-cause quota reduction:** replaces repeated raw file reads with 15-language guard-enriched Tree-sitter contract cards, unified SQLite FTS5 trigram grep, zero-blindspot AST graphs, atomic `patch_verify`, and `~11–22 ms` C++20 hooks.

---

## What's New in `v0.1.1`

- **Guard-Enriched Contracts 2.0 & Unified FTS5:** `-89.5%` range-scoped `read(mode="contract")` payload (preserving control-flow `[guards: ...]` and literal `const_val`), `15.4x–16.2x` faster warm `grep` with omitted-file rollups, `20.6x` faster warm `graph(manifest)`, and `-33.3%` total (`-49.1%` FTS5) cache disk footprint (`0` duplicate `batch_fts` DBs).
- **Zero-Blindspot Graph, Verifier 2.0 & 100% Stdlib Fallback:** `3/3` static FQN & `::` caller recall (`0/3 -> 3/3`), `4/4` deterministic citation-slip catches (`0%` FP on EN/RU), and `8/8` (`100%` recall/precision, `0` decoy FP) pure-Python fallback on Python 3.10–3.14 without Tree-sitter wheels.
- **Expanded C++20 Hooks & 16-Way Contention Immunity:** `6.6x–13.25x` faster across 5 newly-native tools (`write_file`, `run_command`, `search_web`, `manage_task`, `send_message`) + paginated `read_file` (`11.2–22.3 ms` p50), `7.8x` faster p50 / `4.4x` faster p95 under 16-way parallel SQLite load (`0/320` drops), and 16-fixture multi-language async post-edit diagnostics (`0` Python spawns on `.json`).
- **One-Shot CoW, Zero-Spill PCSC & Safe Upgrades:** `3.16x` faster CoW `verify_and_maybe_merge` + zero-mutation `dry_run`, zero-spill 14-file PCSC `brief` (`3.9x` faster) + self-validating `repo_world_snapshots`, 10-point `doctor.bat`, zero-data-loss `v0.1.0 -> v0.1.1` upgrades, and `uninstall.ps1 -KeepMemory`.

---

## Benchmarks

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="AntiLimity v0.1.1 verified benchmarks vs Default Antigravity and v0.1.0" width="100%">
</div>

<details>
<summary><strong>Full benchmark tables: vs. Default Antigravity, v0.1.1 vs. v0.1.0 upgrades, PCSC &amp; W1/W2 formulas</strong></summary>

<br>

### 1. Live Full-Model Multi-File Suite (Combined Task A + Task B)

| Configuration | Calls | `>200k` Calls | KV Cache Read (`cr`) | `W1` | `W2` | Wall-Clock | Blind Quality (max `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `40` | `15` | `6,775,826` | `2,620,096` | `4,436,223` | `883s` (`14m 43s`) | `84.00 / 90.0` (`1` severe hall.) |
| Matched-Prefix Baseline | `40` | `12` | `5,758,377` | `2,212,797` | `3,701,044` | `840s` (`14m 00s`) | `84.85 / 90.0` (`0` hall.) |
| **AntiLimity `v0.1.0` (Live Native, no verify)** | **`18`** | **`0`** | **`1,213,437`** | **`876,618`** | **`1,151,317`** | **`682s` (`11m 22s`)** | **`84.30 / 90.0`** (`0` hall.) |
| **AntiLimity `v0.1.1` (L2-CLI + live `verify`)** | `30` | `4` *(0 pre-verify)* | `3,364,770` | `1,535,420` | `2,306,551` | `950s` (`15m 50s`) | **`84.40 / 90.0`** (`221/221` Task A + `434/435` Task B line cites) |

- **`v0.1.0` Live Native vs. Default:** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-cache (`5.58x`), `15 -> 0` cliffs, `-22.8%` time (`-201s`), `0` hallucinations.
- **`v0.1.1` L2-CLI (+live `verify`) vs. Default:** `-41.4% W1`, `-48.0% W2`, `-11` cliff calls (`0` cliffs pre-verify), `+0.40` blind quality (`84.40/90` vs. `84.00/90`), catching `3` real pre-final errors via `graph(verify)`. *(Includes CLI bridge overhead, `+9.5k` host Turn-1 growth, and voluntary verify loops; see [docs/BENCHMARKS.md](docs/BENCHMARKS.md) Section 4.2.)*
- **Long multi-stage audit (Task D, PCSC handoff):** `12 -> 0` cliffs, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`), `13` concrete Phase-3 bugs vs. `1` in continuous control.

### 2. Verified `v0.1.1` vs. `v0.1.0` Direct Upgrades (Same-Day Controlled A/B & Engine Layer 1)

| Benchmark | `v0.1.0` | `v0.1.1` | Verified Delta |
| :--- | :---: | :---: | :--- |
| **Same-Day Controlled A/B** *(exact `19,639 PT` Turn-1)* | `9` turns · `554.1k` CR · `518.8k` W2 · `332s` · `29.15/30` | **`7` turns · `417.5k` CR · `481.1k` W2 · `307s` · `29.45/30`** | **`-22.2%` turns, `-24.7%` CR, `-7.3%` W2, `-7.5%` wall, `+0.30` blind win** |
| **Range-Scoped `read(mode="contract")`** | `9,189 B` (`1` cut) | **`962 B`** (`0` cuts, guards) | **`-89.5%` bytes** |
| **Warm `grep` (3q / rollup / single) & `manifest`** | `361–485 ms` | **`22.3–31.5 ms`** | **`15.4x–20.6x` faster** |
| **Unified `ace_cache/` Disk Footprint** | `34.54 MB` (`1` `batch_fts`) | **`23.04 MB`** (`0` `batch_fts`) | **`-33.3%` total (`-49.1%` FTS5)** |
| **5 Newly-Native Hooks + Paginated `read_file` (`p50`)** | `144.9–159.6 ms` | **`11.2–22.3 ms`** | **`6.6x–13.25x` faster** |
| **16-Way Parallel SQLite Contention (320 calls)** | `364.4 ms` p50 / `521.7 ms` p95 | **`46.9 ms` p50 / `119.5 ms` p95** | **`7.8x` p50, `4.4x` p95 (`0` drops)** |
| **FQN Recall / Verifier Slips / 7-Lang Stdlib Fallback** | `0/3` · `0/4` · `0/8 (0%)` | **`3/3` · `4/4 (0% FP)` · `8/8 (100%)`** | **Zero-blindspot parity** |

Formulas matching `payload/scripts/agy_quota_audit.py`:
`W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)` where `mult = 2.0` above `200,000` prompt tokens (`10x`/`12x` output) and `1.0` otherwise. Full methodology & boundaries: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Architecture

<div align="center">
  <img src="docs/assets/architecture.svg" alt="AntiLimity v0.1.1 local architecture" width="100%">
</div>

<br>

| Interface | Tier | Role |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Batched 15-lang guard-enriched `contract` (`const_val`, `[guards]`), `symbol` (warm callers), `outline`, `lines` (`@lines`), and `diff` with compact breadcrumbs and AST overflow downgrade. |
| `mcp_ace_grep` | Eager | Unified zero-staleness SQLite FTS5 trigram + regex multi-query search (`0` duplicate DBs) with live enclosing-symbol tags, `[comment]` tags, and omitted-file rollups. |
| `mcp_ace_graph` | Eager | Zero-blindspot FQN/`::`/`OVERRIDES` `dossier`, `impact`, `bundle`, polyglot monorepo `manifest`, 15-lang zero-FP `verify`, and ephemeral-read `JVMS §4` `.jar`/`.jmod` `ext_type`. |
| `mcp_ace_exec` | Eager | Command runner with `stdout#N` slicing, context-window inline-symbol `diagnose`, and atomic `patch_verify` (`dry_run`, Tier-1 offline AST check, 9 allowlisted command families, SHA-256 rollback). |
| `mcp_ace_vm` | Eager | Pre-warmed sandboxed Python VM (`Win32 Job Object` + PEP 578, ReDoS-bounded) with pre-injected stdlib, `S.read_raw()`, `G.guards()`, and `G.overrides()`. |
| `mcp_ace_memory` | Eager | Self-validating Repo World Model (`repo_world_snapshots`), symbol-anchored invariants, and non-spilling Proof-Carrying State Capsules (`pack_handoff <= 8,400 B` / `brief <= 9,200 B`, `0` spills). |
| `branch` · `media` | Lazy (`0 B`) | Incremental CoW / `git worktree` branches with one-shot `verify_cmd` + `auto_merge` (`0` `.pyc` drift) and token-lean local video/screenshot contact sheets. |
| `quota_guard_fast.exe` | Native C++20 | Static-CRT `/MT` `/DEBUG:NONE` dispatcher (`12` native tools, `~11–22 ms` p50), adaptive `user_version=9` pre-cliff telemetry, corrupt-DB triplet self-heal, and 2-tier async diagnostics (`0` spawns on `.json` + 14-lang AST). |

---

## Quick Install

**Requirements:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` recommended for bundled Tree-sitter wheels).

### Prebuilt Release Archive (1-Click)

1. Download **`AntiLimity-v0.1.1-win64.zip`** and **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Extract anywhere (Unicode/Cyrillic paths and spaces supported) and run **`install.bat`**.
3. Pick `[1] Clean Engine` (tools only) or `[2] Full Engineering Profile` (tools + engineering rules), then **restart Antigravity IDE**.

### Zero-Data-Loss Upgrade (`v0.1.0 -> v0.1.1`)

Re-running **`install.bat`** over an existing `v0.1.0` installation upgrades cleanly without data loss:
- Deep-merges your custom `quota_guard_config.json` overrides with `v0.1.1` defaults.
- Runs its post-install self-test against an isolated `ACE_CACHE_DIR`, never wiping live `ace_state.db` memory or repo invariants.
- Atomically rename-swaps locked `quota_guard_fast.exe` and `MANIFEST.sha256`-verified `vendor_py312`.

### From Source (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Auto-compiles `quota_guard_fast.exe` if MSVC is present, or falls back cleanly to pure-Python (`python -S -B`) hooks + 100%-recall stdlib AST/lexical parsers.

<details>
<summary><strong>Silent CLI install, SHA-256 check, health doctor, telemetry audit &amp; uninstall (-KeepMemory)</strong></summary>

```powershell
# Verify archive integrity
Get-FileHash .\AntiLimity-v0.1.1-win64.zip -Algorithm SHA256

# Non-interactive install or upgrade (clean | engineer)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart

# Run 10-point local health doctor (supports --fix and --json)
.\installer\doctor.bat

# Inspect live session savings (supports --compare and --tools)
.\installer\check_quota_audit.bat

# Clean full rollback (restores pre-install backup)
.\installer\uninstall.bat

# Uninstall while keeping ace_state.db repository memory & invariants
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -KeepMemory
```

</details>

---

## Security

- **100% pure source in Git:** zero `.exe`, `.pyd`, or `.dll` committed; release ZIPs ship reproducibly with `SHA256SUMS.txt` and deterministic `vendor_py312/MANIFEST.sha256`.
- **3-DLL static-CRT surface (`/DEBUG:NONE`):** `quota_guard_fast.exe` (`/MT`) imports strictly `winsqlite3.dll`, `bcrypt.dll`, and `KERNEL32.dll` — zero networking DLLs and zero embedded `.pdb` paths.
- **Hardened sandboxes & fail-closed parity:** `ace_vm` enforces AST allowlists, Win32 Job Objects, PEP 578 hooks, and ReDoS kills; `patch_verify` & `merge_branch` block reparse/TOCTOU/ADS/wrapper-tampering/CWD-hijack vectors, strip credential env vars from verification subprocesses, and maintain C++/Python parity across `65+` fuzz vectors and a 512-key JSON DoS cap.
- **Local-only state:** all SQLite WAL databases, unified FTS5 indexes, and logs stay strictly under `%USERPROFILE%\.gemini\`.

<details>
<summary><strong>Repository layout &amp; build/test commands from source</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # MSVC build, Tree-sitter bundle, tests, release packaging
├── docs/                         # Architecture, benchmarks, security, troubleshooting, assets
├── installer/                    # Windows 1-click installer, uninstaller, doctor, quota auditor
├── payload/                      # ACE MCP server, QuotaGuard C++20/Python, profiles, rules, skills
├── scripts/                      # Release packager & repository/binary/ZIP hygiene scanner
└── tests/                        # Core/security (7 suites), installer E2E (7 scenarios), Tier A gates (G1-G9)
```

```powershell
# 1. Static hygiene, version consistency, encoding, syntax, and leak checks
python -B scripts/check_repo_hygiene.py

# 2. Core MCP, security sandbox, PCSC, and QuotaGuard test suite (7/7)
python -B tests/test_core_and_security.py

# 3. Populate gitignored build/prebuilt/ (MSVC C++20 binary + Python 3.12 Tree-sitter wheels)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Build Release ZIP + SHA256SUMS.txt & run E2E installer (7/7) + Tier A stress/gates (G1-G9)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.1-win64.zip
python -B tests/test_v011_stress_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.1-win64.zip
```

</details>

---

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Benchmarks](docs/BENCHMARKS.md) · [Security & Privacy](docs/SECURITY_AND_PRIVACY.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Binary Verification](payload/scripts/README_BINARIES.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) · [MIT License](LICENSE)
