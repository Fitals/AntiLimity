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
│   ├── install.bat / install.ps1  # Windows installer (Clean Engine & Engineer Profile modes)
│   ├── uninstall.bat / .ps1       # Full backup-restoring rollback uninstaller
│   └── check_quota_audit.bat      # Local read-only quota telemetry launcher
├── payload/
│   ├── config/
│   │   └── quota_guard_config.json # Default QuotaGuard v8.0 runtime configuration
│   ├── profiles/
│   │   ├── AGENTS_clean.md        # Clean Engine profile template
│   │   └── AGENTS_engineer.md     # Engineer Profile template
│   ├── rules/ skills/ workflows/  # Antigravity rules, playbooks, and branch workflows
│   └── scripts/
│       ├── README_BINARIES.md     # Source-only Git policy & local prebuilt artifact instructions
│       ├── ace_*.py               # ACE v8.0 MCP server, contracts, graph, oracle, verifier, VM, PCSC
│       ├── quota_guard*.py        # QuotaGuard v8.0 policy engine & Python runner
│       └── src/
│           ├── quota_guard_fast.cpp
│           └── build_fast.bat     # Portable MSVC C++20 static-CRT build script
├── scripts/
│   ├── build_release.py           # Reproducible Windows release ZIP & SHA256SUMS.txt packager
│   └── check_repo_hygiene.py      # Automated leak, BOM, AST, bytecode, ZIP & PE IAT checker
└── tests/
    ├── test_core_and_security.py  # MCP schema, 57-vector red-team parity, VM, C++20 & PCSC tests
    └── test_installer_e2e.py      # 6-scenario isolated temp-home installer & rollback E2E tests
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
cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 /Fo"%OBJ%" "%SRC%" /link /OUT:"%OUT%" winsqlite3.lib bcrypt.lib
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

### 2. Core Engine, Protocol & Adversarial Security Suite
```bat
python -B tests\test_core_and_security.py --exe build\prebuilt\quota_guard_fast.exe
```
*(Omit `--exe` to run the Python-only subset when MSVC Build Tools are unavailable.)*

Verifies:
- Fresh-process `ace_mcp.py` v8.0.0 stdio JSON-RPC handshake, exact eager tool wire schema (`<= 3,326 B`, target `3,319 B`), and hard `MAX_MCP_UTF8_BYTES = 9,600` cap with zero `@h:xx` exploration spills.
- `57/57` `patch_verify` adversarial red-team parity between `quota_guard.py` and `ace_vm.py` (allowlist, `PATH` hijack, `javac @argfile`, NTFS junctions, SHA-256 rollback, BOM/CRLF preservation).
- `ace_vm` Win32 Job-Object + PEP 578 isolation, CoW `.ace_tombstones.json` case/trailing-dot enforcement across `G.*` & `S.*`, and `1.5 s` hard-killed ReDoS worker isolation.
- C++20 <-> Python canonical UTF-8 SHA-256 parity, fail-closed `DELEGATE_PY:*` matrix, predictive pre-cliff Guardrail #2 compaction reset, and stale-worker `mutated_at_ns` protection.
- `ace_verify.py` zero-FP/TP matrix, `PCSC v2` `<= 9,400 B` inline + disk capsule freshness verification, `BufferedAceStatePool` per-TLS `PRAGMA data_version` concurrency, and `vendor_py312` + stdlib fallback resilience.

### 3. End-to-End Installer & Rollback Suite
First ensure `build\prebuilt\quota_guard_fast.exe` and `build\prebuilt\vendor_py312` are populated (see [payload/scripts/README_BINARIES.md](payload/scripts/README_BINARIES.md) for the exact MSVC compile and `pip install --only-binary=:all: --no-compile --target build\prebuilt\vendor_py312 ...` commands), then build and test the release archive:
```bat
python -B scripts\build_release.py --prebuilt-dir build\prebuilt
python -B scripts\check_repo_hygiene.py --check-zip dist\AntiLimity-v0.1.0-win64.zip
python -B tests\test_installer_e2e.py --zip dist\AntiLimity-v0.1.0-win64.zip
```
Verifies:
- Clean Engine and Engineer Profile installations into isolated temporary home directories (including paths with spaces and Unicode/Cyrillic characters).
- Pre-install backup creation, idempotent reinstallation, PowerShell 5.1 AST syntax validity, and clean full restoration via `installer\uninstall.ps1`.

---

## 5. Architectural & Style Invariants

1. **Preserve Core Protocol Budgets:**
   - Keep `ace_mcp.py` eager `tools/list` compact JSON `<= 3,326 B`.
   - **Never** raise `MAX_MCP_UTF8_BYTES` above `9,600 B` (Antigravity silently middle-truncates above `10,240 B`).
   - Keep `PCSC v2` inline summary strictly `<= 9,400 B`.
2. **Preserve Full Reasoning Quality:**
   - Never add prompt directives that throttle Chain-of-Thought length, cap context below `512k`, hard-deny `read_file` or `write_file`, or silently downgrade reasoning/coding/debugging/review tasks to weaker models.
3. **Preserve Parity Across Dual Paths:**
   - Any security rule added to `ace_vm.py` (`patch_verify` or branch jail) **must** be mirrored identically in `quota_guard.py` and covered by a parity test.
   - Any fast-path optimization in `quota_guard_fast.cpp` **must** fail closed (`DELEGATE_PY:*`) on ambiguous or non-canonical inputs.
4. **Line Endings & Portability:**
   - Use **UTF-8 without BOM** and **LF (`\n`)** for all `.py`, `.cpp`, `.md`, `.json`, and `.yml` files.
   - Use **UTF-8 with BOM** strictly for `.ps1` scripts (required by Windows PowerShell 5.1).
   - Never hardcode drive letters, user directories, or IDE install locations.

---

## 6. Zero-Leak Pull Request Checklist

Before requesting review, confirm every item:

- [ ] `python -B scripts\check_repo_hygiene.py` exits with code `0` (`0` leaked paths/secrets, `0` stray BOMs, `0` `.pyc` files, `0` committed `.exe`/`.dll`/`.pyd` binaries).
- [ ] `python -B tests\test_core_and_security.py --exe build\prebuilt\quota_guard_fast.exe` exits with code `0` (`0` failures).
- [ ] `python -B tests\test_installer_e2e.py --zip dist\AntiLimity-v0.1.0-win64.zip` exits with code `0` (`0` failures).
- [ ] If `quota_guard_fast.cpp` was modified, `quota_guard_fast.exe` builds cleanly via `payload\scripts\src\build_fast.bat`, passes `self_check`, and passes `scripts\check_repo_hygiene.py --check-exe` (imports **only** `winsqlite3.dll`, `bcrypt.dll`, and `KERNEL32.dll`).
- [ ] Zero personal usernames, local download paths, private session UUIDs, proxy configs, or API keys appear anywhere in code, tests, docs, or commit messages.
- [ ] Relevant documentation (`docs/ARCHITECTURE.md`, `docs/SECURITY_AND_PRIVACY.md`, `docs/TROUBLESHOOTING.md`, `CHANGELOG.md`) is updated to match behavioral changes.
