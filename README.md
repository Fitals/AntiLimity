# AntiLimity

Local semantic MCP server (`ACE v8.0`) and native C++20 hook dispatcher (`QuotaGuard v8.0`) for Google Antigravity.

[![CI](https://github.com/Fitals/AntiLimity/actions/workflows/ci.yml/badge.svg)](https://github.com/Fitals/AntiLimity/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Fitals/AntiLimity?display_name=tag)](https://github.com/Fitals/AntiLimity/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)

**English** | [Русский](README.ru.md)

[Overview](#overview) · [Benchmarks](#benchmarks) · [Architecture](#architecture) · [Installation](#installation) · [Security](#security-and-privacy) · [Repository Layout](#repository-layout) · [Build & Test](#building-and-testing-from-source) · [Documentation](#documentation)

---

## Overview

In multi-file coding sessions, most token quota is spent re-reading raw source files across turns, growing KV-cache history quadratically and crossing the `200,000`-token long-context tier where input, cache, and output costs double.

AntiLimity eliminates redundant exploration and context-cliff crossings through Google Antigravity's official MCP (`stdio`) and lifecycle Hook interfaces:

- **No model downgrading or reasoning caps:** keeps the full target model and unlocked `512k` context window across analysis, editing, debugging, and review.
- **Strictly local execution:** no cloud proxy, no outbound telemetry, and no modifications to Antigravity binaries or authentication.
- **Structured retrieval instead of raw file loops:** replaces repetitive sequential reads with batched Tree-sitter contract cards, SQLite FTS5 trigram grep, AST call/xref graphs, atomic `patch_verify`, Copy-on-Write branch isolation, and native C++20 pre-cliff telemetry hooks.

---

## Benchmarks

All numbers below come from uncoached live native MCP sessions on the full unmodified model against an open-source 614-file Java / Forge Mixin / Vulkan / GLSL codebase, paired with independent blind ground-truth quality grading. Full raw counters and per-task breakdowns are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

### Combined Live Native Benchmark (Task A + Task B)

| Configuration | Calls | `>200k` Calls | KV Cache Read (`cr`) | `W1` | `W2` | Wall-Clock | Blind Quality (max `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `40` | `15` | `6,775,826` | `2,620,096` | `4,436,223` | `883s` (`14m 43s`) | `84.00 / 90.0` (`1` severe hall.) |
| Matched-Prefix Baseline | `40` | `12` | `5,758,377` | `2,212,797` | `3,701,044` | `840s` (`14m 00s`) | `84.85 / 90.0` (`0` hall.) |
| Live Native ACE v7.0 | `37` | `8` | `4,259,844` | `1,954,286` | `3,028,624` | `841s` (`14m 01s`) | `87.20 / 90.0` (`0` hall.) |
| **Live Native AntiLimity `v0.1.0`** | **`18`** | **`0`** | **`1,213,437`** | **`876,618`** | **`1,151,317`** | **`682s` (`11m 22s`)** | **`84.30 / 90.0` (`0` hall.)** |

### Measured Deltas (`AntiLimity v0.1.0` Live Native)

- **vs. Default Antigravity:** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-cache reads (`5.58x`), `15 -> 0` `>200k` calls, `-22.8%` wall-clock (`-201s`), zero hallucinations.
- **vs. Matched-Prefix Baseline:** `-60.4% W1` (`2.52x`), `-68.9% W2` (`3.21x`), `-78.9%` KV-cache reads (`4.75x`), `12 -> 0` `>200k` calls, `-18.8%` wall-clock (`-158s`).
- **vs. Live Native ACE v7.0:** `-55.1% W1` (`2.23x`), `-62.0% W2` (`2.63x`), `-71.5%` KV-cache reads (`3.51x`), `8 -> 0` `>200k` calls, `-18.9%` wall-clock (`-159s`).
- **Long multi-stage audit (Task D, PCSC v2 handoff):** `12 -> 0` `>200k` calls, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`) across both stages combined; `13` concrete Phase-3 bugs found vs. `1` in continuous single-thread control.

> Because server-side quota billing is proprietary, `W1` and `W2` are defined explicitly over exact local SQLite token counters matching `payload/scripts/agy_quota_audit.py`:
> `W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` and `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)`, where `mult = 2.0` when `prompt_tokens > 200,000` (`10x`/`12x` output above `200k`) and `1.0` otherwise.

---

## Architecture

```mermaid
flowchart LR
    IDE["Google Antigravity IDE"]
    QG["QuotaGuard v8.0 Hook Dispatcher (C++20 / ~14-30 ms)"]
    MCP["ACE v8.0 MCP Server (6 Eager Tools = 3,319 B)"]
    SQL[("Local SQLite WAL State & FTS5 Index")]
    ENG["Semantic Subsystems (Contracts, AST Graph, JVM Bytecode, CoW Branches, Sandboxed VM)"]

    IDE -->|"PreToolUse / PreInvocation / PostToolUse"| QG
    IDE -->|"stdio JSON-RPC"| MCP
    QG -->|"Telemetry, Cliff Advisories, Async Syntax Check"| SQL
    MCP --> ENG
    ENG --> SQL
```

### Components

| Layer | Interface | Responsibility |
| :--- | :--- | :--- |
| **Eager MCP (`3,319 B`)** | `mcp_ace_read` | Batched multi-file `contract`, `symbol`, `outline`, `lines`, and `diff` reader (`root + items`) with enclosing breadcrumbs, `[CLAMPED]` markers, and comment-stripped GLSL contracts. |
| | `mcp_ace_grep` | Zero-staleness SQLite FTS5 trigram and regex multi-query search with `[comment]` classification. |
| | `mcp_ace_graph` | Tree-sitter AST call/xref `dossier`, `impact`, `bundle`, cross-ecosystem `manifest`, deterministic report `verify`, and `javap`-free `.jar`/`.jmod` `ext_type` bytecode inspection. |
| | `mcp_ace_exec` | Command execution with `stdout#N` slicing, inline-symbol `diagnose`, and atomic `patch_verify` (edit, allowlisted verification, SHA-256 rollback on failure or timeout). |
| | `mcp_ace_vm` | Sandboxed Python VM (`Win32 Job Object` + PEP 578 audit hook, no `import`/`os`/`dir`, ReDoS-bounded worker) for multi-hop graph queries and jailed patching. |
| | `mcp_ace_memory` | Persistent repo memory and PCSC v2 (`pack_handoff` / `verify`) pre-cliff handoff capsules (`<= 9,400 B` inline + disk fallback). |
| **Lazy MCP (`0 B` Turn-0)** | `branch`, `media` | Copy-on-Write shadow branches (`create`/`diff`/`merge`/`revert`, `0` `.pyc` drift) and token-lean local media inspection. |
| **Native Hook Engine** | `quota_guard_fast.exe` | Static-CRT C++20 (`/MT`) Windows x64 hook dispatcher (`~14–30 ms` end-to-end, `>5x` faster than Python startup `~158 ms`), predictive pre-cliff telemetry, and async `PostToolUse` syntax diagnostics. |

Full architectural specification: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Installation

**Requirements:** Windows 10/11 x64, Google Antigravity IDE, Python `3.10+` (`3.12` recommended for bundled offline Tree-sitter wheels).

### Option 1: Prebuilt Release Archive (Recommended)

1. Download `AntiLimity-v0.1.0-win64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Verify the archive checksum in PowerShell:
   ```powershell
   Get-FileHash .\AntiLimity-v0.1.0-win64.zip -Algorithm SHA256
   ```
3. Extract the archive to any directory (spaces and Unicode/Cyrillic paths are supported).
4. Run `install.bat` inside the extracted `AntiLimity-v0.1.0-win64` directory and select a profile:
   - `[1] Clean Engine` — installs ACE v8.0 MCP server, QuotaGuard v8.0 hooks, and the minimal tool playbook without engineering persona rules.
   - `[2] Full Engineering Profile` — additionally installs structured root-cause debugging and multi-agent review rules (`rules/` and `skills/`).
5. Restart Antigravity IDE completely so the `ace` MCP server (`3,319 B` eager schema) and QuotaGuard hooks load cleanly.

### Option 2: Install From Source (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

When run directly from a source checkout without prebuilt artifacts:
- If MSVC Build Tools (`cl.exe`) are available, the installer compiles `quota_guard_fast.exe` automatically from [payload/scripts/src/quota_guard_fast.cpp](payload/scripts/src/quota_guard_fast.cpp).
- Otherwise (or with `-NoCompile`), it falls back automatically to pure-Python (`python -S -B`) hooks and the built-in AST outliner.

### Non-Interactive CLI

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile engineer -NonInteractive -NoRestart
```

### Telemetry Audit & Rollback

- **Session audit:** run `check_quota_audit.bat` (or `installer\check_quota_audit.bat`).
- **Uninstall & restore:** run `uninstall.bat` (or `installer\uninstall.bat`). Every install creates a timestamped backup at `%USERPROFILE%\.gemini\_config_backup_<timestamp>_before_antilimity` and restores the previous configuration cleanly.

---

## Security and Privacy

- **Pure auditable source in Git:** zero `.exe`, `.pyd`, `.dll`, or compiled wheel binaries are committed to the repository. Release archives are built reproducibly in GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) from source with `SHA256SUMS.txt`.
- **Minimal native import surface:** `quota_guard_fast.exe` links the static CRT (`/MT`) and imports strictly three Windows OS DLLs (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`) — no networking libraries (`wininet`, `winhttp`, `ws2_32`).
- **Defense-in-depth sandboxing:** `ace_vm` enforces AST allowlists, Win32 Job Objects, PEP 578 audit hooks, junction escape checks, and ReDoS timeouts; `patch_verify` enforces strict command allowlists (`57/57` red-team vectors blocked with C++/Python parity) and atomic SHA-256 rollback.
- **Local-only state:** all SQLite databases, FTS5 indexes, and logs stay under `%USERPROFILE%\.gemini\`.

Details and PE32+ verification steps: [docs/SECURITY_AND_PRIVACY.md](docs/SECURITY_AND_PRIVACY.md) and [payload/scripts/README_BINARIES.md](payload/scripts/README_BINARIES.md).

---

## Repository Layout

```text
AntiLimity/
├── .github/workflows/ci.yml      # MSVC build, Tree-sitter wheel bundle, tests, tagged releases
├── docs/                         # Architecture, benchmarks, security model, troubleshooting
├── installer/                    # Windows 1-click installer, uninstaller, quota auditor
├── payload/
│   ├── config/                   # QuotaGuard v8.0 default configuration
│   ├── profiles/                 # Clean Engine & Full Engineering AGENTS.md templates
│   ├── rules/ & skills/          # Optional engineering rules and ACE operational playbook
│   ├── scripts/                  # ACE v8.0 MCP server, semantic modules, QuotaGuard C++20/Python
│   └── workflows/ace_branch/     # CoW branch orchestration workflow
├── scripts/                      # Reproducible release packager & repository hygiene scanner
└── tests/                        # Core/security test suite (7 suites) & installer E2E suite (6 scenarios)
```

---

## Building and Testing From Source

```powershell
# 1. Static hygiene, encoding, syntax, and leak checks
python -B scripts/check_repo_hygiene.py

# 2. Core MCP, security sandbox, PCSC v2, and QuotaGuard test suite (7 suites)
python -B tests/test_core_and_security.py

# 3. Populate gitignored build/prebuilt/ (MSVC C++20 binary + offline Python 3.12 Tree-sitter wheels)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Build reproducible Windows x64 Release ZIP + SHA256SUMS.txt (into gitignored dist/)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt

# 5. End-to-end installer/uninstaller tests on Cyrillic+spaces sandboxes (6 scenarios)
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.0-win64.zip
```

See [payload/scripts/README_BINARIES.md](payload/scripts/README_BINARIES.md) for standalone PE32+ import verification.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — system topology, four empirical quota laws, MCP protocol, semantic subsystems, and C++20 hook architecture
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — raw token counters, `W1`/`W2` formulas, blind quality judge audits (Tasks A–D), and limitations
- [docs/SECURITY_AND_PRIVACY.md](docs/SECURITY_AND_PRIVACY.md) — threat model, sandbox invariants, and binary verification
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — first-run checklist, Python matrix, SmartScreen, Unicode/Cyrillic paths, and rollback
- [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

---

## License

MIT License — see [LICENSE](LICENSE). Third-party Tree-sitter runtime and grammar licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
