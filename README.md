<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Local Semantic MCP Engine & Native C++20 Hooks for Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.0](https://img.shields.io/badge/release-v0.1.0-0969da.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <strong>English</strong> · <a href="README.ru.md">Русский</a>
  </p>

  <p>
    <a href="#live-comparison">Live Demo</a> ·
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
  <img src="docs/assets/demo.gif" alt="Live replay: Default Antigravity vs AntiLimity v0.1.0" width="100%">
</div>

<br>

- **Full model intelligence:** zero model downgrading, zero thinking caps, full `512k` context window unlocked.
- **Strictly local:** runs through official Antigravity MCP (`stdio`) and Hooks — zero cloud proxy, zero outbound network calls, zero IDE patching.
- **Root-cause quota reduction:** replaces repeated raw file reads with Tree-sitter contract cards, SQLite FTS5 trigram grep, AST graphs, atomic `patch_verify`, and `~14–30 ms` C++20 hooks.

---

## Benchmarks

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="AntiLimity v0.1.0 vs Default Antigravity live benchmarks" width="100%">
</div>

<details>
<summary><strong>Full raw token counters, long-session PCSC handoff &amp; cost formulas (W1 / W2)</strong></summary>

<br>

| Configuration (Combined Task A + Task B) | Calls | `>200k` Calls | KV Cache Read (`cr`) | `W1` | `W2` | Wall-Clock | Blind Quality (max `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `40` | `15` | `6,775,826` | `2,620,096` | `4,436,223` | `883s` (`14m 43s`) | `84.00 / 90.0` (`1` severe hall.) |
| Matched-Prefix Baseline | `40` | `12` | `5,758,377` | `2,212,797` | `3,701,044` | `840s` (`14m 00s`) | `84.85 / 90.0` (`0` hall.) |
| **AntiLimity `v0.1.0`** | **`18`** | **`0`** | **`1,213,437`** | **`876,618`** | **`1,151,317`** | **`682s` (`11m 22s`)** | **`84.30 / 90.0` (`0` hall.)** |

- **vs. Default Antigravity:** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-cache (`5.58x`), `15 -> 0` cliffs, `-22.8%` time (`-201s`), `0` hallucinations.
- **vs. Matched-Prefix Baseline:** `-60.4% W1` (`2.52x`), `-68.9% W2` (`3.21x`), `-78.9%` KV-cache (`4.75x`), `12 -> 0` cliffs, `-18.8%` time (`-158s`).
- **Long multi-stage audit (Task D, PCSC handoff):** `12 -> 0` cliffs, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`), `13` concrete Phase-3 bugs vs. `1` in continuous control.

Formulas matching `payload/scripts/agy_quota_audit.py`:
`W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)` where `mult = 2.0` above `200,000` prompt tokens (`10x`/`12x` output) and `1.0` otherwise. Full methodology: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Architecture

<div align="center">
  <img src="docs/assets/architecture.svg" alt="AntiLimity v0.1.0 local architecture" width="100%">
</div>

<br>

| Interface | Tier | Role |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Batched `contract`, `symbol`, `outline`, `lines`, and `diff` reader (`root + items`) with enclosing breadcrumbs and `[CLAMPED]` bounds. |
| `mcp_ace_grep` | Eager | Zero-staleness SQLite FTS5 trigram + regex multi-query search with `[comment]` tagging. |
| `mcp_ace_graph` | Eager | Tree-sitter call/xref `dossier`, `impact`, `bundle`, cross-ecosystem `manifest`, citation `verify`, and `javap`-free `.jar`/`.jmod` `ext_type`. |
| `mcp_ace_exec` | Eager | Command runner with `stdout#N` slicing, inline-symbol `diagnose`, and atomic `patch_verify` (auto SHA-256 rollback). |
| `mcp_ace_vm` | Eager | Sandboxed Python VM (`Win32 Job Object` + PEP 578, ReDoS-bounded) for multi-hop AST queries and jailed patching. |
| `mcp_ace_memory` | Eager | Persistent repo invariants and Proof-Carrying State Capsules (`pack_handoff` / `verify`, `<= 9,400 B` inline). |
| `branch` · `media` | Lazy (`0 B`) | Copy-on-Write shadow branches (`0` `.pyc` drift) and token-lean local video/screenshot contact sheets. |
| `quota_guard_fast.exe` | Native C++20 | Static-CRT `/MT` hook dispatcher (`~14–30 ms`), predictive `200k` pre-cliff telemetry, and async `PostToolUse` syntax diagnostics. |

---

## Quick Install

**Requirements:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` recommended for bundled Tree-sitter wheels).

### Prebuilt Release Archive (1-Click)

1. Download **`AntiLimity-v0.1.0-win64.zip`** and **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Extract anywhere (Unicode/Cyrillic paths and spaces supported) and run **`install.bat`**.
3. Pick `[1] Clean Engine` (tools only) or `[2] Full Engineering Profile` (tools + engineering rules), then **restart Antigravity IDE**.

### From Source (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Auto-compiles `quota_guard_fast.exe` if MSVC is present, or falls back cleanly to pure-Python (`python -S -B`) hooks + stdlib AST outliner.

<details>
<summary><strong>Silent CLI install, SHA-256 check, telemetry audit &amp; clean uninstall</strong></summary>

```powershell
# Verify archive integrity
Get-FileHash .\AntiLimity-v0.1.0-win64.zip -Algorithm SHA256

# Non-interactive install (clean | engineer)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart

# Inspect live session savings
.\installer\check_quota_audit.bat

# Clean full rollback (restores %USERPROFILE%\.gemini\_config_backup_<timestamp>_before_antilimity)
.\installer\uninstall.bat
```

</details>

---

## Security

- **100% pure source in Git:** zero `.exe`, `.pyd`, or `.dll` committed; release ZIPs are reproducibly built with `SHA256SUMS.txt`.
- **3-DLL static-CRT surface:** `quota_guard_fast.exe` (`/MT`) imports only `winsqlite3.dll`, `bcrypt.dll`, and `KERNEL32.dll` — zero networking DLLs.
- **Hardened sandboxes:** `ace_vm` enforces AST allowlists, Win32 Job Objects, PEP 578 hooks, and ReDoS kills; `patch_verify` blocks `57/57` red-team vectors with C++/Python parity.
- **Local-only state:** all SQLite WAL databases, FTS5 indexes, and logs stay strictly under `%USERPROFILE%\.gemini\`.

<details>
<summary><strong>Repository layout &amp; build/test commands from source</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # MSVC build, Tree-sitter bundle, tests, release packaging
├── docs/                         # Architecture, benchmarks, security, troubleshooting, assets
├── installer/                    # Windows 1-click installer, uninstaller, quota auditor
├── payload/                      # ACE MCP server, QuotaGuard C++20/Python, profiles, rules, skills
├── scripts/                      # Release packager & repository hygiene scanner
└── tests/                        # Core/security (7 suites) & installer E2E (6 scenarios)
```

```powershell
# 1. Static hygiene, encoding, syntax, and leak checks
python -B scripts/check_repo_hygiene.py

# 2. Core MCP, security sandbox, PCSC, and QuotaGuard test suite
python -B tests/test_core_and_security.py

# 3. Populate gitignored build/prebuilt/ (MSVC C++20 binary + Python 3.12 Tree-sitter wheels)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Build Release ZIP + SHA256SUMS.txt & run 6-scenario E2E installer tests
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.0-win64.zip
```

</details>

---

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Benchmarks](docs/BENCHMARKS.md) · [Security & Privacy](docs/SECURITY_AND_PRIVACY.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Binary Verification](payload/scripts/README_BINARIES.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) · [MIT License](LICENSE)
