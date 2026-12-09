# Troubleshooting & Operations Guide

This guide covers first-run activation, Python version compatibility, Windows Unicode path handling, SmartScreen / local C++20 compilation, local quota auditing, and clean uninstallation.

---

## 1. First-Run Activation Checklist

After running `installer\install.bat` (or `installer\install.ps1`):

1. **Restart Antigravity IDE once.**
   - **Hooks (`quota_guard_fast.exe` / `hooks.json`)** take effect immediately on the next agent turn.
   - **The MCP server (`ace_mcp.py`)** is spawned once per Antigravity IDE session and caches imported modules in `sys.modules`. A single IDE restart ensures Antigravity loads `ace_mcp.py` with all 6 eager + 2 lazy tools (`3,319 B` wire schema).
2. **Verify the native C++20 dispatcher self-check:**
   ```bat
   "%USERPROFILE%\.gemini\config\scripts\quota_guard_fast.exe" self_check
   ```
   Expected result: exit code `0` and JSON output reporting `"status":"ok"` (internal protocol `"version":"8.0"`).
3. **Verify `ace_mcp.py` startup without mutating caches:**
   ```powershell
   $init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"check","version":"1.0"}}}'
   $init | python -u -B "$env:USERPROFILE\.gemini\config\scripts\ace_mcp.py"
   ```
   Expected result: JSON-RPC response containing `"serverInfo":{"name":"ace",...}`.
4. **Verify config:** Open `%USERPROFILE%\.gemini\config\quota_guard_config.json` and confirm `"product": "AntiLimity"` and `"release": "0.1.0"`.

---

## 2. Python Version Compatibility Matrix

AntiLimity requires **64-bit CPython 3.10+** on Windows. The installer automatically detects real CPython installations and skips the Microsoft Store alias stub (`WindowsApps\python.exe`).

| Python Version (x64) | Tree-sitter Status | Behavior & Recommended Action |
| :--- | :--- | :--- |
| **Python 3.12 (Recommended)** | **Offline Full (`14/14` grammars)** | Automatically activates bundled relocatable `scripts\vendor_py312` (`python`, `java`, `c`, `cpp`, `c_sharp`, `rust`, `go`, `javascript`, `typescript`, `tsx`, `lua`, `glsl`, `json`, `kotlin`) with zero internet access and zero `pip install`. |
| **Python 3.11 / 3.13 / 3.14** | **Graceful Stdlib Fallback** *(or optional `pip`)* | **Zero crashes.** `ace_common.load_portable_treesitter()` detects ABI mismatch safely and falls back to built-in stdlib AST/regex contract, outline, and manifest parsers (verified `100%` bit-for-bit manifest parity). To enable native Tree-sitter on 3.11/3.13/3.14, optionally run: `python -m pip install "tree-sitter>=0.25" tree-sitter-python tree-sitter-java tree-sitter-javascript tree-sitter-typescript tree-sitter-cpp tree-sitter-rust tree-sitter-go` (or place wheels in `scripts\vendor_core_pyXY` + `scripts\vendor_abi3`). |
| **Microsoft Store Stub (`WindowsApps`)** | Not usable | Automatically skipped by the installer. Install real CPython 3.12 via [python.org](https://www.python.org/downloads/) or `winget install Python.Python.3.12`, then re-run `installer\install.bat`. |
| **Python < 3.10** | Unsupported | Upgrade to CPython 3.12 x64 (AntiLimity uses PEP 604 `X \| Y` syntax and modern stdlib APIs). |

To check which Tree-sitter loader path is active on your machine:

```bat
python -B -c "import sys; sys.path.insert(0, r'%USERPROFILE%\.gemini\config\scripts'); import ace_common; print(ace_common.load_portable_treesitter())"
```

---

## 3. Windows Unicode, Cyrillic & Spaces in `%USERPROFILE%` Paths

Windows accounts whose `%USERPROFILE%` directory contains non-ASCII characters (Cyrillic, CJK, accented Latin) or spaces are supported natively:

- **Native C++20 Hook Binary:** `quota_guard_fast.exe` uses wide UTF-16 Win32 APIs (`GetEnvironmentVariableW`, `GetModuleFileNameW`, `GetFullPathNameW`, `LCMapStringEx`, `CreateProcessW`) and canonicalizes paths to UTF-8 internally — never relying on narrow ANSI code pages.
- **Installer Encoding Hygiene:** `installer\install.ps1` and `installer\uninstall.ps1` intentionally carry a UTF-8 BOM so Windows PowerShell 5.1 parses Unicode messages accurately, while every deployed configuration/script file in `%USERPROFILE%\.gemini\config\` is written strictly as **UTF-8 without BOM**.
- **Relocatable `vendor_py312`:** Verified under isolated `python -I -S -B` inside directories containing both Cyrillic characters and spaces (`14/14` grammars load cleanly).

### Common Windows Shell Gotchas
- **PowerShell ExecutionPolicy blocks `.ps1` directly:** Always launch via `installer\install.bat` (or run `powershell -NoProfile -ExecutionPolicy Bypass -File installer\install.ps1`).
- **Garbled non-ASCII output in legacy `cmd.exe`:** Run `chcp 65001` before inspecting CLI output, or use Windows Terminal / PowerShell 7.

---

## 4. Windows SmartScreen / Unsigned `quota_guard_fast.exe`

The Git repository commits only pure auditable source code (`payload\scripts\src\quota_guard_fast.cpp`), while GitHub Release ZIPs (`AntiLimity-v0.1.0-win64.zip`) include a CI-built `quota_guard_fast.exe` with `SHA256SUMS.txt`. Because AntiLimity is an open-source project without a paid commercial Authenticode certificate, Windows SmartScreen or Defender may display a standard *"Windows protected your PC / Unknown publisher"* warning for the prebuilt binary.

You have three transparent options:

### Option A — Inspect the Prebuilt Binary Before Trusting It
Verify that `quota_guard_fast.exe` imports **only** `winsqlite3.dll`, `bcrypt.dll`, and `KERNEL32.dll` (zero network DLLs, zero VC++ Redistributables):

```bat
dumpbin /imports "%USERPROFILE%\.gemini\config\scripts\quota_guard_fast.exe"
```

Or verify directly with pure Python (no Visual Studio required):

```bat
python -B scripts\check_repo_hygiene.py --check-exe "%USERPROFILE%\.gemini\config\scripts\quota_guard_fast.exe"
```

### Option B — Recompile Locally in ~2 Seconds From Source
1. Install **Visual Studio Build Tools 2022** (or 2019) with the *"Desktop development with C++"* workload.
2. Run the portable build script (auto-discovers `vcvars64.bat` via `vswhere.exe`):
   ```bat
   payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe
   python -B scripts\check_repo_hygiene.py --check-exe build\prebuilt\quota_guard_fast.exe
   ```
   *(Omitting the output argument builds directly to `payload\scripts\quota_guard_fast.exe`; running `installer\install.bat` from a raw `git clone` also compiles `quota_guard_fast.exe` automatically whenever MSVC Build Tools are present.)*
3. Copy the freshly compiled binary to `%USERPROFILE%\.gemini\config\scripts\quota_guard_fast.exe` or re-run `installer\install.bat`.

### Option C — Pure-Python Hook Fallback (Zero `.exe` Execution)
If an enterprise endpoint policy forbids running unsigned `.exe` binaries (or if installing from a raw `git clone` without MSVC Build Tools):

1. When installing from a raw `git clone` without MSVC installed, `installer\install.bat` automatically configures `hooks.json` to run the pure-Python `quota_guard_runner.py` (`python -S -B`).
2. To switch an existing release-ZIP install to pure-Python hooks manually, open `%USERPROFILE%\.gemini\config\hooks.json` and replace `quota_guard_fast.exe` command invocations with your Python interpreter running `quota_guard_runner.py` (for example: `"<python.exe>" -S -B "<USERPROFILE>\\.gemini\\config\\scripts\\quota_guard_runner.py"`).
3. All security guards, branch path-jails, loop detection, and telemetry remain 100% functional (hook latency increases from `~14–30 ms` to `~150 ms`).

---

## 5. Inspecting Token & Quota Telemetry

Run the bundled local audit launcher:

```bat
installer\check_quota_audit.bat
```

This invokes `%USERPROFILE%\.gemini\config\scripts\agy_quota_audit.py` strictly read-only against your local Antigravity SQLite conversation databases and reports:

- Per-conversation call count, peak `prompt_tokens`, and `>200k` 2x-cliff turns
- Input, cache-read, thinking, and visible output token totals
- Canonical `W1` and `W2` weighted quota consumption
- Cache hit efficiency and per-tool breakdown

### Understanding Predictive Pre-Cliff Advisories (`L1` / `L2`)
- When a long session approaches the `200k` 2x pricing cliff (`L1` at `>= 175k` effective or `>= 160k` with velocity projected `>= 198k`; `L2` at `>= 185k`), QuotaGuard injects a **non-blocking** advisory via `PreInvocation.injectSteps`.
- The `512k` context window remains unlocked — you can continue working normally, or pack a clean `PCSC v2` handoff capsule (`mcp_ace_memory(action="pack_handoff")`) to resume in a fresh `<200k` thread without re-reading the codebase.
- To recover structured state from a past or stalled conversation with **zero LLM tokens**, run:
  ```bat
  python -B "%USERPROFILE%\.gemini\config\scripts\ace_pcsc.py" extract <conversation_id> --repo "<path_to_repo>"
  ```

---

## 6. Common Issues & Quick Fixes

| Symptom | Root Cause | Resolution |
| :--- | :--- | :--- |
| MCP tools missing `contract`, `patch_verify`, `manifest`, or `ext_type` | Antigravity IDE has not been restarted since installation (old `ace_mcp.py` still resident in memory) | Restart Antigravity IDE once. |
| `patch_verify` denies a verification command (`CMD_JAIL_VIOLATION`) | `patch_verify` strictly allows only bare allowlisted runners (`python -m unittest\|pytest\|py_compile`, `javac -proc:none`, `cargo check\|test`, `go test`, `npm test`) without shell chains | Use an allowlisted verifier command in `patch_verify`, or run arbitrary build scripts via `mcp_ace_exec(action="run")`. |
| `read(mode="contract")` shows basic outline without Tree-sitter annotations | Running Python 3.11/3.13/3.14 without `tree-sitter>=0.25` installed | Install CPython 3.12 x64 (uses bundled offline `vendor_py312`) or install `tree-sitter>=0.25` wheels via `pip`. |
| Stale repo graph or FTS index after manual external file moves | Cached SQLite DB under `ace_cache\` | Close Antigravity and delete `%USERPROFILE%\.gemini\config\scripts\ace_cache\{graph,fts,contracts}_*.db*`; caches rebuild automatically on next query. |
| `mcp_ace_exec` or `mcp_ace_vm(mode="patch")` denied inside a subagent | Subagent was spawned read-only (`EnableWriteTools=false`) or attached to a `readonly` branch | Expected security behavior. Run mutations only from root or write-enabled branches (`cow` / `git_worktree`). |
| Leftover CoW staging folders in `%TEMP%\ace_branches\` after hard crash | Interrupted branch workflow | Inspect or discard branches via `mcp_ace_branch(action="list")` / `revert`, or safely remove unused subdirectories inside `%TEMP%\ace_branches\` once Antigravity is closed. |

---

## 7. Clean Full Rollback & Uninstallation

AntiLimity automatically creates a timestamped backup of your pre-existing `~/.gemini/config/` files during installation.

To remove AntiLimity and restore your previous configuration cleanly:

1. Run:
   ```bat
   installer\uninstall.bat
   ```
   *(Or silently via PowerShell: `powershell -NoProfile -ExecutionPolicy Bypass -File installer\uninstall.ps1 -Silent`)*
2. Restart Antigravity IDE once so the running MCP server process exits cleanly.

Uninstallation restores your backed-up `AGENTS.md`, `hooks.json`, and `mcp_config.json`, removes AntiLimity-managed scripts/skills/workflows, and **never** touches your Antigravity conversation history, login session, or workspace source repositories.
