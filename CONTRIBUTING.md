# Contributing to AntiLimity

Thank you for your interest in improving **AntiLimity**! Every contribution must uphold our core engineering invariants: **full flagship reasoning quality (no token diet or model downgrades), 100% local execution via official Antigravity extensibility, strict security parity, and zero personal/host data leaks.**

---

## 1. Repository Layout

```text
AntiLimity/
├── .github/workflows/ci.yml       # Windows CI: hygiene, MSVC build, PE IAT check, release ZIP, tests
├── docs/
│   ├── ARCHITECTURE.md            # System topology, Four Empirical Quota Laws, subsystem design
│   ├── BENCHMARKS.md              # Ground-truth benchmark methodology and results
│   ├── SECURITY_AND_PRIVACY.md    # Local-only model, static-CRT IAT, sandbox & parity invariants
│   └── TROUBLESHOOTING.md         # First-run checks, Python matrix, SmartScreen, rollback
├── installer/
│   ├── install.bat / install.ps1  # Transactional zero-data-loss Windows installer & multi-hop upgrader (-AutonomyMode, -AdminRoot, -UltraCode)
│   ├── uninstall.bat / .ps1       # Full pre-install rollback uninstaller (-KeepMemory, -RollbackLastUpgrade)
│   ├── admin.bat                  # Admin Mode CLI (status, on <root>, off, mode, scope, checkpoint, rollback, audit)
│   ├── ultracode.bat              # UltraCode CLI (status, on, off, tier, mission, plan, pack, audit)
│   ├── doctor.bat                 # Health doctor (17 checks), --gc-cache, Admin Mode & --ultracode launcher
│   └── check_quota_audit.bat      # Local read-only quota telemetry, --tools heatmap & --compare launcher
├── payload/
│   ├── config/
│   │   └── quota_guard_config.json # Default QuotaGuard + Admin Mode + UltraCode configuration (deep-merged on upgrade)
│   ├── plugin/                    # Official Antigravity Plugin bundle (strict schemas/v1/plugin.json, /admin & /ultracode skills, rules, logo)
│   ├── profiles/
│   │   ├── AGENTS_clean.md        # Clean Engine profile template
│   │   └── AGENTS_engineer.md     # Engineer Profile template
│   ├── rules/ skills/ workflows/  # Antigravity rules, playbooks (incl. /admin & /ultracode), and branch workflows
│   ├── ui/
│   │   └── admin_panel.html       # Self-contained offline SEP-1865 MCP App UI panel (ui://antilimity/admin-panel.html, < 56 KiB)
│   └── scripts/
│       ├── README_BINARIES.md     # Source-only Git policy & local prebuilt artifact instructions
│       ├── ace_*.py               # ACE MCP server, ace_admin.py, ace_ultracode.py, contracts, graph, oracle, verifier, VM, PCSC v2.3
│       ├── quota_guard*.py        # QuotaGuard policy engine & Python runner (PreInvocation/PreToolUse/PostToolUse/Stop)
│       └── src/
│           ├── quota_guard_fast.cpp
│           └── build_fast.bat     # Portable MSVC C++20 static-CRT build script
├── scripts/
│   ├── build_release.py           # Reproducible Windows release ZIP, MANIFEST.sha256 & SHA256SUMS.txt
│   └── check_repo_hygiene.py      # Automated leak, version, BOM, HTML/CSS/JS, plugin schema, AST, ZIP & PE IAT checker
└── tests/
    ├── test_core_and_security.py        # MCP schema, 80+ SEC-1..10 red-team parity, VM, C++20 & PCSC tests
    ├── test_v011_stress_and_gates.py    # Regression G1-G9 latency, SQLite, polyglot & SEC-1/2/3 gates
    ├── test_v012_endurance_and_gates.py # Extreme E1-E10 5k-file scaling, 32-way WAL, 100-call MCP & SEC-1..10
    ├── test_v013_admin_mode.py          # 7-gate Admin Mode suite (A1-A7: WAL v11+, SEC-11, checkpoints, Stop, MCP App UI, plugin)
    ├── test_v014_ultracode.py           # 7-gate UltraCode suite (U1-U7: WAL v12, T0-T3 parity, context_pack, workstreams, anti-thrash, SEC-12 5x2, UI)
    └── test_installer_e2e.py            # 10-scenario isolated temp-home installer, Admin Mode, UltraCode, rollback & upgrade E2E tests
```

---

## 2. Prerequisites & Local Development Workflow

- **OS:** Windows 10/11 (x64)
- **Python:** 64-bit CPython **3.12** (recommended to exercise bundled `vendor_py312`; Python 3.11 / 3.13 / 3.14 also welcome for verifying stdlib fallback)
- **C++ Toolchain (optional, required only if editing `quota_guard_fast.cpp`):** Visual Studio 2022 or 2019 Build Tools with the *"Desktop development with C++"* workload (`cl.exe`, Windows SDK with `winsqlite3.lib` and `bcrypt.lib`)

> **Important:** Always run Python commands inside the repository with **`python -B`** (or `PYTHONDONTWRITEBYTECODE=1`) so `__pycache__/*.pyc` bytecode files — which embed local filesystem paths in `co_filename` metadata — are never generated inside `payload/`.

### Step-by-Step Local Loop

1. Create a feature branch from `main`:
   ```bat
   git checkout -b feat/your-change
   ```
2. Make targeted changes inside `payload/`, `installer/`, `tests/`, or `docs/`.
3. If you modified `payload/scripts/src/quota_guard_fast.cpp`, rebuild the native dispatcher locally (Section 3).
4. Run all three mandatory verification suites (Section 4).
5. Review `git status` and `git diff` against the Zero-Leak PR Checklist (Section 6) before opening a pull request.

---

## 3. Rebuilding `quota_guard_fast.exe` Locally

This Git repository is intentionally **100% source-only** (never commit `.exe`, `.pyd`, or `.dll` binaries — see `payload/scripts/README_BINARIES.md`). `payload\scripts\src\build_fast.bat` dynamically locates `vcvars64.bat` via `%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe` (with standard fallback paths) and compiles using zero-redistributable static-CRT flags:

```bat
if not exist build\prebuilt mkdir build\prebuilt
payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe
```

Exact compiler invocation enforced by `build_fast.bat`:

```bat
cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 /Fo"%OBJ%" "%SRC%" /link /DEBUG:NONE /OPT:REF /OPT:ICF /OUT:"%OUT%" winsqlite3.lib bcrypt.lib
```

After compiling (~2 seconds), verify both the self-check and the 3-DLL static-CRT import table:

```bat
"build\prebuilt\quota_guard_fast.exe" self_check
python -B scripts\check_repo_hygiene.py --check-exe build\prebuilt\quota_guard_fast.exe
```

The PE32+ Import Table **must** contain **only** `winsqlite3.dll`, `bcrypt.dll`, and `KERNEL32.dll`. Any PR introducing `VCRUNTIME140*`, `MSVCP140*`, `ucrtbase.dll`, or networking DLLs (`WS2_32.dll`, `WINHTTP.dll`, etc.) will be rejected.

---

## 4. Running Verification Suites

All three suites run completely offline against isolated temporary directories and never mutate your host `%USERPROFILE%\.gemini\config\`:

### 1. Repository Hygiene & Privacy Gate
```bat
python -B scripts\check_repo_hygiene.py
```
Verifies:
- Zero hardcoded user paths, hostnames, private tokens, or forbidden personal strings across both text and binary files (ASCII + UTF-16LE/BE).
- Strict UTF-8 BOM discipline (`0` BOM on all `.py`, `.cpp`, `.md`, `.json`, `.yml`, `.bat` files; UTF-8 BOM strictly preserved on Windows PowerShell 5.1 `.ps1` files).
- Zero `__pycache__`, `*.pyc`, `pyvenv.cfg`, committed binaries (`.exe`/`.dll`/`.pyd`), or temporary SQLite artifacts inside the Git tree.
- Clean Python AST parsing across all scripts, exact 3-DLL PE32+ static-CRT verification (`--check-exe`), and release archive verification (`--check-zip`).

### 2. Core Engine, Protocol, Regression, Endurance, Admin Mode & UltraCode Suites
```bat
python -B tests\test_core_and_security.py --exe build\prebuilt\quota_guard_fast.exe
python -B tests\test_v011_stress_and_gates.py --exe build\prebuilt\quota_guard_fast.exe --no-strict-timing
python -B tests\test_v012_endurance_and_gates.py --exe build\prebuilt\quota_guard_fast.exe --zip dist\AntiLimity-v0.1.4.1-win64.zip
python -B tests\test_v013_admin_mode.py --exe build\prebuilt\quota_guard_fast.exe --zip dist\AntiLimity-v0.1.4.1-win64.zip
python -B tests\test_v014_ultracode.py --exe build\prebuilt\quota_guard_fast.exe --zip dist\AntiLimity-v0.1.4.1-win64.zip
```
*(Omit `--exe` / `--zip` to run the pure-Python subset when MSVC Build Tools or a built archive are unavailable.)*

Verifies:
- Fresh-process `ace_mcp.py` stdio JSON-RPC handshake, exact eager tool wire schema (`3,294 B <= 3,316 B`), lazy `ultracode` + `admin` tools, MCP `resources` (`ui://antilimity/admin-panel.html`, `text/html;profile=mcp-app`, `< 56 KiB`), hard `MAX_MCP_UTF8_BYTES = 9,600` cap, 100-call FD/handle & RAM leak bounds, and non-spilling `PCSC` v2.3 SHA-256 `memory(brief, scope="HO2-...") <= 9,200 B` (`0` `@h:xx` spills).
- 80+ `SEC-1..SEC-10` red-team defenses + 40+ `SEC-11A..11E` Admin Mode Workspace Ownership Contract vectors + 120-check `SEC-12A..12C` 5x2 UltraCode Permission Orthogonality & workstream write-lock collision vectors with C++20 <-> Python parity.
- Adaptive `T0/T1/T2/T3` EN+RU complexity classifier parity (`< 1 ms` C++20 p95, asymmetric hysteresis), grounded `context_pack <= 8,400 B`, durable Mission Anchor, Kahn's DAG workstream planner & `ace_branch` CoW wave merge, zero-spawn `A->B->A` edit SHA-256 anti-thrash + `[ULTRACODE PIVOT]`, unified `Stop` Blind-Spot Audit (cap `<= 1`, combined `<= 2`), and server-confirmed purple UI active styling across all 5 modes.
- Two-tier checkpoints (Tier A SHA-256 snapshot + pre-rollback safety + atomic restore + Tier B CoW branch), 10-ecosystem `detect_verify_toolchain`, bounded self-recovery (`>=2` pivot, cap 3 -> `BLOCKED`), official `Stop` hook EN+RU anti-stall & Verify Gate, and strict `plugin.json` schema compliance.
- Bounded 4-worker warm VM pool (`G.path`, `G.field_access`, `G.mixin_map`, `S.ast_slice`, `S.diff`), pure-Python 3-way CoW merge + Gate 1.5 AST syntax gate, and `1.5 s` hard-killed ReDoS worker isolation.
- 32-way / 500-op WAL v12 concurrency, `v8/v9/v10/v11 -> v12` migration, corrupt-DB triplet self-heal, `%TEMP%`-wipe rehydration, `O(delta)` transcript cursor, 4-format zero-spawn C++20 Tier-0 validators (`.json`, `.toml`, `.xml`/`.svg`, `.yaml`/`.yml`), and semantic anti-thrash.
- 5,000-file polyglot monorepo scaling (`< 5 ms` warm watcher SLA), AST-boundary-snapped truncation, Graph 2.5 (`path`, `READS_FIELD`, `dossier(depth=2)`), FTS5 structural filters + `|` OR pushdown, generic Manifest 2.5, Verifier 2.5, Repo World Model 2.0, and `0 WinError 32` handle release.

### 3. End-to-End Installer, Upgrade & Rollback Suite
First ensure `build\prebuilt\quota_guard_fast.exe` and `build\prebuilt\vendor_py312` are populated (see [payload/scripts/README_BINARIES.md](payload/scripts/README_BINARIES.md) for the exact MSVC compile and `pip install --only-binary=:all: --no-compile --target build\prebuilt\vendor_py312 ...` commands), then build and test the release archive:
```bat
python -B scripts\build_release.py --prebuilt-dir build\prebuilt
python -B scripts\check_repo_hygiene.py --check-zip dist\AntiLimity-v0.1.4.1-win64.zip
python -B tests\test_installer_e2e.py --zip dist\AntiLimity-v0.1.4.1-win64.zip
```
Verifies:
- Clean Engine and Engineer Profile installations into isolated temporary home directories (including paths with spaces, parentheses, `&`, and Unicode/Cyrillic characters).
- Multi-hop zero-data-loss upgrades (`v0.1.0` / `v0.1.1` / `v0.1.2` / `v0.1.3` -> `v0.1.4`) preserving custom `quota_guard_config.json`, deep-merging `"autonomy"` & `"ultracode"` defaults, wiring `-AutonomyMode admin`, `-UltraCode` (orthogonal to Local Permissions), `Stop` hook, `mcp_ace_admin`/`mcp_ace_ultracode` matchers, unified UI panel, `/admin` & `/ultracode` skills, zero-duplication plugin (`plugins\antilimity\`), `ultracode.bat` CLI round-trip, live `ace_state.db` row preservation, pre-install backup pointer, `ReadOnly` file swaps, `engineer -> clean` rule cleanup, mid-install failure auto-rollback, sibling `mcp_config.json` key preservation on uninstall, 17-check `--doctor --deep`, and `uninstall.ps1 -KeepMemory`.
- Pre-install backup creation, idempotent reinstallation, PowerShell 5.1 AST syntax validity, and clean full restoration via `installer\uninstall.ps1`.

---

## 5. Architectural & Style Invariants

1. **Preserve Core Protocol Budgets:**
   - Keep `ace_mcp.py` eager `tools/list` compact JSON `<= 3,316 B` (exact `3,294 B`; hard ceiling `3,400 B`).
   - **Never** raise `MAX_MCP_UTF8_BYTES` above `9,600 B` (Antigravity silently middle-truncates above `10,240 B`).
   - Keep `PCSC` v2.3 `pack_handoff` inline strictly `<= 8,400 B` (`## UltraCode Mission State <= 450 B`, `0 B` when OFF) and `memory(brief, scope="HO2-...")` strictly `<= 9,200 B` with `allow_spill=False`.
2. **Preserve Full Reasoning Quality & Immutable Safety:**
   - Never add prompt directives that throttle Chain-of-Thought length, cap context below `512k`, hard-deny `read_file` or `write_file`, expose fake model knobs (`thinking_budget`, `reasoning_effort`, `temperature`, `top_p`), or silently downgrade reasoning/coding/debugging/review tasks to weaker models.
   - Never weaken `forbid_os_elevation = true`, `never_elevate_permissions = true`, `SEC-11A..11E`, `SEC-12A..12C`, zero non-admin overhead (`autonomy.mode != "admin"`), or zero UltraCode-OFF / `T0` overhead.
3. **Preserve Parity Across Dual Paths:**
   - Any security rule or classifier rule added to `ace_vm.py`, `ace_admin.py`, or `ace_ultracode.py` **must** be mirrored identically in `quota_guard.py` / `quota_guard_fast.cpp` and covered by a parity test.
   - Any fast-path optimization in `quota_guard_fast.cpp` **must** fail closed (`DELEGATE_PY:*`) on ambiguous or non-canonical inputs.
4. **Line Endings & Portability:**
   - Use **UTF-8 without BOM** and **LF (`\n`)** for all `.py`, `.cpp`, `.md`, `.json`, `.svg`, `.html`, `.css`, `.js`, and `.yml` files.
   - Use **UTF-8 with BOM** and **CRLF (`\r\n`)** strictly for `.ps1` scripts (required by Windows PowerShell 5.1), and **0-BOM + CRLF** for `.bat`/`.cmd` files.
   - Never hardcode drive letters, user directories, or IDE install locations.

---

## 6. Zero-Leak Pull Request Checklist

Before requesting review, confirm every item:

- [ ] `python -B scripts\check_repo_hygiene.py` exits with code `0` (`0` leaked paths/secrets, `0` legacy labels, unified `0.1.4` version, `0` stray BOMs, valid `plugin.json` schema, `0` `.pyc` files, `0` `payload/scripts/ace_cache/` DBs, `0` committed `.exe`/`.dll`/`.pyd` binaries).
- [ ] `python -B tests\test_core_and_security.py --exe build\prebuilt\quota_guard_fast.exe` exits with code `0` (`0` failures).
- [ ] `python -B tests\test_v011_stress_and_gates.py --exe build\prebuilt\quota_guard_fast.exe --no-strict-timing` exits with code `0` (`0` failures).
- [ ] `python -B tests\test_v012_endurance_and_gates.py --exe build\prebuilt\quota_guard_fast.exe --zip dist\AntiLimity-v0.1.4.1-win64.zip` exits with code `0` (`0` failures).
- [ ] `python -B tests\test_v013_admin_mode.py --exe build\prebuilt\quota_guard_fast.exe --zip dist\AntiLimity-v0.1.4.1-win64.zip` exits with code `0` (`0` failures).
- [ ] `python -B tests\test_v014_ultracode.py --exe build\prebuilt\quota_guard_fast.exe --zip dist\AntiLimity-v0.1.4.1-win64.zip` exits with code `0` (`0` failures).
- [ ] `python -B tests\test_installer_e2e.py --zip dist\AntiLimity-v0.1.4.1-win64.zip` exits with code `0` (`0` failures).
- [ ] If `quota_guard_fast.cpp` was modified, `quota_guard_fast.exe` builds cleanly via `payload\scripts\src\build_fast.bat`, passes `self_check`, and passes `scripts\check_repo_hygiene.py --check-exe` (imports **only** `winsqlite3.dll`, `bcrypt.dll`, and `KERNEL32.dll`, with zero `.pdb` path leaks).
- [ ] Zero personal usernames, local download paths, private session UUIDs, proxy configs, or API keys appear anywhere in code, tests, docs, or commit messages.
- [ ] Relevant documentation (`docs/ARCHITECTURE.md`, `docs/SECURITY_AND_PRIVACY.md`, `docs/TROUBLESHOOTING.md`, `CHANGELOG.md`) is updated to match behavioral changes.
