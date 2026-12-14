# Troubleshooting & Operations Guide

This guide covers first-run activation, Python version compatibility, Windows Unicode path handling, SmartScreen / local C++20 compilation, local quota auditing, and clean uninstallation.

---

## 1. First-Run Activation Checklist

After running `installer\install.bat` (or `installer\install.ps1`):

1. **Restart Antigravity IDE once.**
   - **Hooks (`quota_guard_fast.exe` / `hooks.json`, incl. `Stop` and `mcp_ace_ultracode`)** take effect immediately on the next agent turn.
   - **The MCP server (`ace_mcp.py`)** is spawned once per Antigravity IDE session and caches imported modules in `sys.modules`. A single IDE restart ensures Antigravity loads `ace_mcp.py` (`v0.1.4.1`) with all 6 eager (`3,294 B <= 3,316 B`) + 4 lazy (`media`, `branch`, `admin`, `ultracode`) + app-only `admin_ui_action` tools and `ui://antilimity/admin-panel.html`.
   - **Official Plugin (`%USERPROFILE%\.gemini\config\plugins\antilimity\`):** Auto-discovered by Antigravity without duplicate MCP servers or duplicate hooks (provides `/admin` and `/ultracode` skills plus `admin_mode` and `ultracode_mode` rules).
2. **Run the local health doctor (12 fast / 17 `--deep` checks incl. WAL v12, Admin Mode & UltraCode) & cache GC:**
   ```bat
   installer\doctor.bat
   installer\doctor.bat --deep --json
   installer\doctor.bat --ultracode status --json
   installer\doctor.bat --gc-cache --dry-run
   ```
   *(Or directly: `python -B "%USERPROFILE%\.gemini\config\scripts\agy_quota_audit.py" --doctor --deep` — supports `--fix`, `--json`, `--gc-cache`, `--mode`, `--admin-status`, `--admin-audit`, `--admin-rollback`, and `--ultracode on|off|status`.)*
3. **Verify the native C++20 dispatcher self-check:**
   ```bat
   "%USERPROFILE%\.gemini\config\scripts\quota_guard_fast.exe" self_check --fast
   ```
   Expected result: exit code `0` and JSON output reporting `"version":"0.1.4.1"`.
4. **Verify `ace_mcp.py` startup without mutating live caches:**
   ```powershell
   $env:ACE_CACHE_DIR = Join-Path $env:TEMP "antilimity_probe_cache"
   $init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"check","version":"0.1.4.1"}}}'
   $init | python -u -B "$env:USERPROFILE\.gemini\config\scripts\ace_mcp.py"
   ```
   Expected result: JSON-RPC response containing `"serverInfo":{"name":"ace","version":"0.1.4.1"}` and `"resources"` capability.
5. **Verify config:** Open `%USERPROFILE%\.gemini\config\quota_guard_config.json` and confirm `"product": "AntiLimity"`, `"version": "0.1.4.1"`, `"autonomy": { "forbid_os_elevation": true, ... }`, and `"ultracode": { "never_elevate_permissions": true, ... }`.

### Transactional Zero-Data-Loss Upgrades (`v0.1.0` / `v0.1.1` / `v0.1.2` / `v0.1.3` -> `v0.1.4.1`)
Re-running `installer\install.bat` over an existing installation upgrades safely without data loss:
- Existing `quota_guard_config.json` customizations are **deep-merged** with new `0.1.4.1` `"autonomy"` and `"ultracode"` defaults (user overrides are preserved; `forbid_os_elevation` and `never_elevate_permissions` are always enforced `true`).
- Pass optional `-AutonomyMode <request_review|default|auto|turbo|admin>`, `-AdminRoot <path>`, and/or `-UltraCode` to `installer\install.ps1` to configure either axis independently during non-interactive deployment (`-UltraCode` never alters `autonomy.mode`).
- Steps `[4/8]`–`[7/8]` run transactionally: any mid-install error or live self-test failure triggers **automatic rollback** to the pre-install snapshot without clobbering `_antilimity_preinstall_backup.txt` or `_antilimity_last_backup.txt`.
- The original pre-install backup pointer (`_antilimity_preinstall_backup.txt`) is preserved across multi-hop upgrades so `uninstall.bat` restores your true pre-install baseline (use `uninstall.ps1 -RollbackLastUpgrade` to revert only the last upgrade).
- Switching `-Profile engineer` -> `-Profile clean` automatically removes unmodified engineer-only rules/skills tracked in `.antilimity_profile_files.json` while preserving user-modified files, and `ReadOnly` attributes are cleared safely before atomic swaps.
- The installer self-test runs strictly against an isolated temporary `ACE_CACHE_DIR`, temporary `state.db`, and isolated default-mode + UltraCode-OFF config copy, so your live `ace_state.db` (`repo_knowledge`, `vm_runs`, `exec_runs`, `repo_world_snapshots`, `admin_*`, `ultracode_*`) is **never** wiped.
- `quota_guard_fast.exe` and `vendor_py312` (gated by `MANIFEST.sha256`) use **atomic Windows rename-swaps**, so upgrading while Antigravity briefly holds a file lock succeeds cleanly.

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

The Git repository commits only pure auditable source code (`payload\scripts\src\quota_guard_fast.cpp`), while GitHub Release ZIPs (`AntiLimity-v0.1.4.1-win64.zip`) include a CI-built `quota_guard_fast.exe` with `SHA256SUMS.txt` and `vendor_py312/MANIFEST.sha256`. Because AntiLimity is an open-source project without a paid commercial Authenticode certificate, Windows SmartScreen or Defender may display a standard *"Windows protected your PC / Unknown publisher"* warning for the prebuilt binary.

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

## 5. Admin Mode & UltraCode CLI, Health Doctor & Quota Telemetry (`admin.bat` / `ultracode.bat` / `doctor.bat` / `check_quota_audit.bat`)

### Admin Mode Control (`admin.bat`, Unified Control Panel & `/admin`)
You can toggle Admin Mode and manage locked workspace roots, checkpoints, and rollbacks either visually inside Antigravity's native-themed unified control panel (`ui://antilimity/admin-panel.html` / `/admin`) or from any Windows terminal with `0 ms` restart delay:

```bat
installer\admin.bat                                   :: Interactive 5-mode selector & status dashboard
installer\admin.bat status                            :: Show current mode, locked roots, phase & telemetry
installer\admin.bat on "D:\Projects\MyRepo"           :: Activate Admin Mode locked to MyRepo
installer\admin.bat off                               :: Return immediately to Default mode (0 Admin overhead)
installer\admin.bat mode turbo                        :: Switch mode (request_review|default|auto|turbo|admin)
installer\admin.bat scope add "D:\Projects\OtherRepo" :: Add an authorized workspace root
installer\admin.bat checkpoint pre_refactor           :: Create a Tier A SHA-256 snapshot
installer\admin.bat rollback chk_0123456789           :: Atomic byte-exact rollback (with pre_rollback safety)
installer\admin.bat audit --json                      :: Inspect decisions, checkpoints & recovery log
```

### UltraCode Control (`ultracode.bat`, Unified Purple Control Panel & `/ultracode`)
UltraCode is strictly orthogonal to Local Permissions (`SEC-12A`: `never_elevate_permissions = true`). Toggle it from the unified control panel (`ui://antilimity/admin-panel.html` / `/ultracode`) or directly via `ultracode.bat`:

```bat
installer\ultracode.bat status                        :: Show UltraCode state, tier, mission & thrash counters
installer\ultracode.bat on                            :: Enable UltraCode (never alters Local Permissions mode)
installer\ultracode.bat on --tier T2                  :: Enable UltraCode with a pinned complexity tier
installer\ultracode.bat off                           :: Disable UltraCode immediately (0 B hook overhead)
installer\ultracode.bat tier auto                     :: Return complexity routing to automatic T0-T3 mode
installer\ultracode.bat mission --set "Refactor auth" --root "D:\Projects\MyRepo"
installer\ultracode.bat pack "verify_token" --root "D:\Projects\MyRepo"
installer\ultracode.bat audit --json                  :: Full status, missions, workstreams, hypotheses & SEC-12 check
```

### Health Doctor & Quota Telemetry (`doctor.bat` / `check_quota_audit.bat`)

Run the bundled local health doctor or audit launcher:

```bat
installer\doctor.bat
installer\doctor.bat --deep
installer\doctor.bat --ultracode status --json
installer\doctor.bat --gc-cache --dry-run
installer\doctor.bat --mode admin --root "D:\Projects\MyRepo"
installer\doctor.bat --admin-status
installer\doctor.bat --admin-audit
installer\check_quota_audit.bat
installer\check_quota_audit.bat --compare <cid_a> <cid_b>
installer\check_quota_audit.bat --tools <cid>
```

`agy_quota_audit.py` runs strictly read-only against your local Antigravity SQLite conversation databases (with `--doctor --fix` optionally repairing local config/stale lock issues, `--mode` / `--admin-rollback` delegating to `ace_admin.py`, `--ultracode` delegating to `ace_ultracode.py`, and `--gc-cache` pruning stale caches/orphaned temp branches) and reports:

- Fast (`12`) & `--deep` (`17`) health checks (`--doctor [--deep] [--fix] [--json]`, incl. Check `#12 ultracode_health`, Win32 watcher health, WAL v12 & Admin Mode checks, disk breakdown, hook latency bench, and `vendor_py312/MANIFEST.sha256`)
- Cache garbage collection (`--gc-cache [--dry-run] [--max-age-days 30] [--vacuum] [--purge-reverts] [--json]`)
- Per-conversation call count, peak `prompt_tokens`, `est_turns_to_200k`, and `>200k` 2x-cliff turns
- Input, cache-read, thinking, and visible output token totals + side-by-side A/B comparison (`--compare`)
- Canonical `W1` and `W2` weighted quota consumption, cache hit efficiency, and WAL v12 per-tool inflow heatmaps (`--tools <cid|all>`)

### Understanding Adaptive Predictive Pre-Cliff Advisories (`L1` / `L2`)
- When a long session approaches the `200k` 2x pricing cliff (calibrated `bpt_ema` early L1 at `>= 145k` when velocity-projected `>= 195k`, or direct single-shot L2 at `>= 188k`), QuotaGuard injects a **non-blocking** advisory with zero-IO tool-bloat attribution via `PreInvocation.injectSteps`.
- The `512k` context window remains unlocked — you can continue working normally, or pack a clean non-spilling `PCSC` v2.3 handoff capsule (`mcp_ace_memory(action="pack_handoff")`) to resume in a fresh `<200k` thread without re-reading the codebase.
- To recover structured state from a past or stalled conversation with **zero LLM tokens**, run:
  ```bat
  python -B "%USERPROFILE%\.gemini\config\scripts\ace_pcsc.py" extract <conversation_id> --repo "<path_to_repo>"
  ```

---

## 6. Common Issues & Quick Fixes

| Symptom | Root Cause | Resolution |
| :--- | :--- | :--- |
| MCP tools missing `ultracode`, `admin`, `contract`, `patch_verify`, `manifest`, or `ext_type` | Antigravity IDE has not been restarted since installation (old `ace_mcp.py` still resident in memory) | Restart Antigravity IDE once. |
| UltraCode toggle does not appear in Antigravity's built-in composer `Local Permissions` popup | Antigravity's built-in IDE popup has no extension API; AntiLimity never patches IDE binaries | Open the unified official MCP App UI panel via `/admin`, `/ultracode`, or the sidebar `Admin Mode` / `UltraCode` entrypoints (`ui://antilimity/admin-panel.html`). |
| Model call to `mcp_ace_ultracode(action="set_enabled")` prompts `force_ask` or denies Local Permissions args | Intentional `SEC-12B` anti-self-toggle and cross-axis permission orthogonality guard | Toggle UltraCode directly in the unified Control Panel UI (`_UI_NONCE` authenticated) or run `installer\ultracode.bat on|off`. |
| Worker edit denied with `SEC-12C` ("File ownership lock held by active workstream") | Another active `running` workstream owns that file's `write_globs` in Wave `W` | Coordinate via `mcp_ace_ultracode(action="replan")`, edit only files inside your own workstream, or wait for `merge_wave`. |
| Admin Mode denies every edit with `SEC-11B` ("authorized_roots is empty") | Admin Mode fails closed until at least one real workspace root is locked | Lock your project folder via the unified Control Panel, `/admin`, or `installer\admin.bat on "<path_to_repo>"`. |
| Admin Mode prompts (`force_ask`) on `git push` or `mcp_ace_admin(set_mode/set_scope)` | Intentional `SEC-11D` (external push consent) and `SEC-11E` (anti-self-elevation) gates | Approve in the Antigravity UI prompt, or change mode/scope directly in the Control Panel UI (`admin_ui_action`) or `installer\admin.bat`. |
| Admin Mode denies `git reset --hard` or `git clean -fd` (`SEC-11D`) | Pre-destructive checkpoint gate requires a checkpoint newer than 120 seconds | Run `mcp_ace_admin(action="checkpoint", label="pre_destructive")` or `installer\admin.bat checkpoint pre_destructive`, then retry. |
| Admin Mode denies `runas` / `sudo` / `-Verb RunAs` (`SEC-11A`) | `forbid_os_elevation = true` is a non-overridable security invariant across C++20, Python, and SQLite | Run OS-level administrative actions manually outside the agent session. |
| `%TEMP%` was cleaned mid-session while Admin Mode or UltraCode was active | Hot `%TEMP%\agy_quota_guard\state.db` was removed | No manual fix needed — the next `PreInvocation` or `Stop` hook automatically rehydrates Admin and UltraCode session/mission/workstream/hypothesis state from durable `ace_cache\ace_state.db` and `quota_guard_config.json`. |
| `patch_verify` denies a verification command (`CMD_JAIL_VIOLATION`) | `patch_verify` strictly allows only bare allowlisted runners (`python -m unittest\|pytest\|py_compile`, `javac -proc:none`, `cargo check\|test\|clippy`, `go test\|vet`, `npm test`, system-PATH `tsc --noEmit`, `dotnet test\|build --no-restore`) without shell chains or response files | Use an allowlisted verifier command (or `cmd="dry_run"` for zero-write preview) in `patch_verify`, or run arbitrary build scripts via `mcp_ace_exec(action="run")`. |
| `read(mode="contract")` shows basic outline without Tree-sitter annotations | Running Python 3.10/3.11/3.13/3.14 without `tree-sitter>=0.25` installed | Install CPython 3.12 x64 (uses bundled offline `vendor_py312`) or install `tree-sitter>=0.25` wheels via `pip`. Built-in stdlib fallback still provides `>= 85%` recall and `>= 80%` precision. |
| Stale repo graph or FTS index after manual external file moves | Non-ephemeral repos are watched live via Win32 `ReadDirectoryChangesW` with `O(k)` incremental invalidation; corrupted DBs can be pruned or reset cleanly | Run `installer\doctor.bat --deep` or `installer\doctor.bat --gc-cache`; caches rebuild automatically on next query. |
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
   *(Or silently via PowerShell: `powershell -NoProfile -ExecutionPolicy Bypass -File installer\uninstall.ps1 -Silent` — add **`-KeepMemory`** to preserve `ace_cache\ace_state.db`, or **`-RollbackLastUpgrade`** to revert only the most recent upgrade instead of restoring the original pre-install baseline.)*
2. Restart Antigravity IDE once so the running MCP server process exits cleanly.

Uninstallation restores your pre-install `AGENTS.md`, `hooks.json` (removing `Stop` and all `quota-guard` hooks), and `mcp_config.json` (preserving sibling top-level keys and custom MCP servers), removes AntiLimity-managed scripts (including `ace_admin.py` and `ace_ultracode.py`), `ui\admin_panel.html`, `plugins\antilimity\`, skills (including `skills\admin\` and `skills\ultracode\`), and workflows, and **never** touches your Antigravity conversation history, login session, or workspace source repositories.
