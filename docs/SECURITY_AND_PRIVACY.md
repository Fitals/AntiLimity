# Security & Privacy Architecture

AntiLimity (`v0.1.4.1`) is designed under a **100% local, zero-telemetry, defense-in-depth** security model. Every claim in this document is verifiable directly in the repository source code and enforced by automated adversarial regression suites (`tests/test_core_and_security.py`, `tests/test_v011_stress_and_gates.py`, `tests/test_v012_endurance_and_gates.py`, `tests/test_v013_admin_mode.py`, and `tests/test_v014_ultracode.py`).

---

## 1. Local-Only & Official Extensibility Guarantees

- **Zero IDE Binary Modification & Honest Platform Boundary:** AntiLimity installs strictly inside Antigravity's official user configuration directory (`%USERPROFILE%\.gemini\config\`) via `hooks.json`, `mcp_config.json`, `quota_guard_config.json`, `AGENTS.md`, `ui/`, `plugins/antilimity/`, `skills/`, `rules/`, `workflows/`, and `scripts/`. It **never** patches, injects DLLs into, or alters `language_server_windows_x64.exe`, Electron/asar bundles, or any Antigravity binary, never clobbers `config.json` permission grants, never fabricates fake model knobs, and never bypasses Antigravity's native `Deny > Ask > Allow` authority.
- **Zero Network Telemetry & Zero External API Calls:** Neither `quota_guard_fast.exe`, `payload/ui/admin_panel.html` (`< 56 KiB`, default-deny CSP `default-src 'none'`, zero external URLs, zero `localStorage`), nor any Python module in `payload/scripts/` opens outbound sockets, collects analytics, checks for remote updates, or transmits code/prompts/metadata off-machine.
- **Zero-Duplication Plugin Deployment:** `install.ps1` deploys `payload/plugin/` to `%USERPROFILE%\.gemini\config\plugins\antilimity\` (providing `/admin`, `/ultracode`, `admin_mode.md`, and `ultracode_mode.md`) while omitting plugin `mcp_config.json` and `hooks.json` so global `ace` + global `hooks.json` remain the sole MCP server and hook registration.
- **Local-Only State Storage:** All caches, checkpoints, mission anchors, and telemetry databases live strictly on local disk:
  - `%USERPROFILE%\.gemini\config\scripts\ace_cache\ace_state.db` (handles, `seen_files`, `file_mutations`, `handoff_capsules`, branch metadata, durable WAL v12 `admin_*` tables, and durable `ultracode_*` tables)
  - `%USERPROFILE%\.gemini\config\scripts\ace_cache\admin_checkpoints\blobs\` (content-addressed Tier A SHA-256 rollback blobs, LRU-capped at `64 MiB` / `25` checkpoints)
  - `%USERPROFILE%\.gemini\config\scripts\ace_cache\{graph,fts,contracts,ext_oracle}_<repo_id>.db` (LRU-pruned per-repository caches, capped at `250 MiB` / `12` repos)
  - `%TEMP%\agy_quota_guard\state.db` (WAL `user_version = 12` hook loop history, rolling pre-cliff telemetry, pending async syntax diagnostics, and hot `admin_*` + `ultracode_*` mirror)
  - `%TEMP%\ace_branches\` (temporary CoW branch staging directories)
- **Secret Redaction:** `ace_branch.py` and `ace_pcsc.py` scrub common credential patterns (`ya29.*`, `Bearer *`, `sk-*`, `gh[pousr]_*`, `AIza*`, `oauth_token`, `access_token`, `refresh_token`, `api_key`, `client_secret`, `password`, `cookie`) before persisting logs or handoff capsules.
- **No Silent Write Blocking (Non-Admin Modes):** Report verification (`ace_verify.py`) is strictly on-demand via `mcp_ace_graph(action="verify")`. Outside explicit Admin Mode (`autonomy.mode == "admin"`), active branch jails, or explicit `SEC-12C` intra-swarm workstream write locks when UltraCode is active, AntiLimity never restricts normal `write_file`/`edit_file` workflows.

---

## 2. Static-CRT Native Binary Transparency (`quota_guard_fast.exe`)

The Git repository commits **100% pure, auditable source code** (zero `.exe`, `.pyd`, or `.dll` binaries in Git — see `payload/scripts/README_BINARIES.md`). The prebuilt native hook dispatcher `quota_guard_fast.exe` shipped inside GitHub Release archives (`AntiLimity-v0.1.4.1-win64.zip`, accompanied by `SHA256SUMS.txt` and `vendor_py312/MANIFEST.sha256`) is built transparently by GitHub Actions (`.github/workflows/ci.yml`) from `payload/scripts/src/quota_guard_fast.cpp` using `payload/scripts/src/build_fast.bat` with strict MSVC static-CRT and zero-PDB flags:

```bat
cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 /Fo"%OBJ%" "%SRC%" /link /DEBUG:NONE /OPT:REF /OPT:ICF /OUT:"%OUT%" winsqlite3.lib bcrypt.lib
```

### Verifiable 3-DLL PE32+ Import Surface

Inspecting the PE32+ Import Address Table (IAT) of `quota_guard_fast.exe` (enforced automatically in CI via `python -B scripts/check_repo_hygiene.py --check-exe <exe>`) shows **only three Windows inbox system DLLs**:

| Imported DLL | Purpose |
| :--- | :--- |
| `winsqlite3.dll` | Windows inbox SQLite3 engine for WAL-mode `state.db` and `ace_state.db` access |
| `bcrypt.dll` | Windows CNG (`BCryptHashData`) SHA-256 canonical argument hashing |
| `KERNEL32.dll` | Standard Win32 file, process, high-resolution time (`GetSystemTimePreciseAsFileTime`), locale case-folding (`LCMapStringEx`), and path (`GetModuleFileNameW`, `GetEnvironmentVariableW`, `CreateProcessW`) APIs |

- **Zero VC++ Redistributable dependencies** (`VCRUNTIME140*`, `MSVCP140*`, `ucrtbase.dll` are statically linked via `/MT`).
- **Zero `.pdb` / build-host path leaks** (enforced by `/DEBUG:NONE` and audited automatically by `scripts/check_repo_hygiene.py --check-exe`).
- **Zero network DLL imports** (no `WS2_32.dll`, `WINHTTP.dll`, `WININET.dll`, or `DNSAPI.dll`).
- **Zero hardcoded user paths** (dynamic runtime resolution via `GetModuleFileNameW`, `GetEnvironmentVariableW(L"USERPROFILE")`, and `GetTempPathW`).
- **Reproducible local build:** Anyone with Visual Studio Build Tools can recompile `quota_guard_fast.exe` locally in ~2 seconds via `payload\scripts\src\build_fast.bat` (or switch `hooks.json` to pure-Python `quota_guard_runner.py` with zero native `.exe` execution).
- **Fail-Open Host Safety:** The native dispatcher wraps execution in Win32 Structured Exception Handling (SEH) and C++ `catch(...)` guards so a corrupted file or transient OS fault can never crash or deadlock Antigravity.

---

## 3. Defense-in-Depth Sandbox Model

```mermaid
flowchart TD
    Call["Agent Tool Invocation\n(exec patch_verify | vm | read_file | edit_file)"]
    Fast["Layer 1: C++20 quota_guard_fast.exe\nCanonical UTF-8 SHA-256 | Fail-Closed Type/Key/Float Checks"]
    Slow["Layer 2: Python quota_guard.py\nBranch Path-Jail | RO Subagent Enforcement | 85-Vector SEC-1..10 Guard"]
    MCP["Layer 3: ace_mcp.py + ace_vm.py Host Broker\nAtomic patch_verify | Reparse/Junction Block | CoW Tombstones"]
    Worker["Layer 4: Isolated Subprocess Workers\nWin32 Job Object (256 MiB, ActiveProcessLimit=1)\nPEP 578 sys.addaudithook | 1.5s Hard-Killed ReDoS Worker"]

    Call --> Fast
    Fast -->|"DELEGATE_PY:* (Fail-Closed)"| Slow
    Fast -->|"Proven Safe Fast-Pass"| MCP
    Slow -->|"Deny (Policy Violation)"| Block["Blocked with Explicit Reason"]
    Slow -->|"Allow / Pin branch_id"| MCP
    MCP --> Worker
```

### 3.1 `exec(action="patch_verify")` & Branch Execution Security Boundary (`SEC-1` – `SEC-10`)

Both `quota_guard.py` (dedicated `action == "patch_verify"` branch inside `PreToolUse`) and `ace_vm.AtomicPatchAndVerify` (`_validate_and_split_cmd` run unconditionally on ALL sessions, jailed or non-jailed) enforce identical **strict positive** validation rules with **zero divergence**:

1. **Strict Positive Executable & Unclustered Flag Allowlist (9 Command Families):**
   - Allowed executable families (strictly bare names — **no** slashes, backslashes, drive letters, `@responsefile`, `/` switches, or `..` in `tokens[0]`):
     - `python` / `python3` / `python.exe` **only** with `-m {unittest, pytest, py_compile}` (`python -c` and arbitrary scripts are rejected).
     - `javac` / `javac.exe` **only** with mandatory `-proc:none` and zero `@argfile` tokens anywhere.
     - `cargo` / `cargo.exe` **only** with `check`, `test`, or `clippy` (positive flag allowlist; after `--`, strictly `-D`/`-W`/`-A`/`-F` + safe lint identifier; blocks `--config`).
     - `go` / `go.exe` **only** with `test` or `vet` (positive flag allowlist; blocks `-vettool`/`--vettool`, `-exec`/`--exec`, `-toolexec`, `-overlay`, `-modfile`, `-C`, `-gcflags`).
     - `npm` / `npm.cmd` **only** with `test` or strict safe script identifier.
     - `tsc` / `tsc.cmd` **only** via system `PATH` outside `repo_root`/`jail_root` (explicitly rejecting in-repo `node_modules/.bin/tsc`), requiring `--noEmit` with a strict positive flag allowlist (blocks `--incremental`, `--tsBuildInfoFile`, `--generateTrace`, `--watch`, `--build`, `--outDir`, `@rsp`).
     - `dotnet` / `dotnet.exe` **only** with `test` or `build` and mandatory `--no-restore`, strict positive flag allowlist (blocks `@rsp`, `/p:`, `-p:`, `--property`, `-t:`, `-bl:`, `--binaryLogger`, `-o`/`--output`, `--results-directory`, `--settings`, `--diag`).
   - Explicitly blocks shell interpreters (`cmd`, `powershell`, `pwsh`, `bash`, `sh`, `zsh`, `wsl`, `wscript`, `cscript`, `mshta`, `rundll32`, `reg`, `schtasks`, `certutil`, `bitsadmin`) and shell/batch metacharacters.
2. **System-`PATH`-Only Resolution & Companion-Dir Wrapper Integrity (SEC-2):**
   - Resolves bare executables exclusively from absolute directories on `PATH` lying **outside both `active_root` and `repo_root`** with `NoDefaultCurrentDirectoryInExePath=1`, neutralizing CWD hijacking (e.g. a planted `python.exe`, `.\pytest.bat`, or `npm.cmd`).
   - In `ace_branch._resolve_isolated_executable()`, path-qualified binaries are rejected EXCEPT repo wrappers (`gradlew`, `gradlew.bat`, `mvnw`, `mvnw.cmd`) ONLY when: (a) `ace_common.is_reparse_or_link()` is `False` on the wrapper AND companion directory (`gradle/wrapper` or `.mvn/wrapper`), (b) zero staged/added/modified entries exist in the branch for the wrapper OR any file inside the companion directory, AND (c) every file in the wrapper + companion directory matches `repo_root`'s unmodified SHA-256 byte-for-byte (blocking both modified `./gradlew` and staged trojan `gradle-wrapper.jar`).
3. **Fail-Closed Reparse/Junction Containment, ADS/Device Rejection & Gate-4 TOCTOU Guard (SEC-1):**
   - Shared `ace_common.is_reparse_or_link()` checks Win32 `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) and fails closed (`True`) on unreadable existing paths; `ace_common.has_unsafe_win_name_or_ads()` rejects Win32 reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`) and NTFS Alternate Data Streams (`:`).
   - `merge_branch` re-verifies reparse points AND `verify_patch_sha256` against staged bytes immediately before every Gate-4 write or unlink, neutralizing time-of-check-to-time-of-use (TOCTOU) attacks.
4. **Subprocess Secret Stripping (SEC-3):**
   - Both `AtomicPatchAndVerify._run_auto_check()` and `.apply()` execute verification commands inside `_build_safe_subprocess_env()` with `NoDefaultCurrentDirectoryInExePath=1`, stripping API keys, OAuth tokens, GitHub PATs, and cloud credentials from the child process environment.
5. **Atomic Writes & Guaranteed SHA-256 Rollback:**
   - Writes through a temporary file + atomic `os.replace`, preserving original UTF-8 BOM and exact per-line `\r\n` / `\n` line endings, with guaranteed SHA-256 rollback on syntax error, test failure, timeout, or OS error (plus zero-write `cmd="dry_run"` preview).
6. **4-Way `SEC-6` – `SEC-10` Path, Shell, Manifest & Media Hardening (`ace_common.py`, `quota_guard.py`, `quota_guard_fast.cpp`, `ace_vm.py`, `ace_branch.py`, `quota_media_sheets.py`):**
   - **SEC-6 (Tilde & Device Path Parity):** Shared `ace_common.has_tilde_prefix()`, `is_win_device_or_extended_path()`, `has_ntfs_ads()`, and `validate_safe_rel_or_abs_path()` reject `~`, `~/`, `~\`, `~user/`, `\\?\`, `\\.\`, NTFS ADS (`:`), and reserved Win32 names uniformly across `cow`, `git_worktree`, `patch_verify`, `ace_vm`, and C++20 `NormalizeWinPathLowerUtf8` (fail-closed delegate).
   - **SEC-7 (Unconditional `git_worktree` ADS/Device Check):** `has_unsafe_win_name_or_ads()` runs unconditionally across BOTH `cow` AND `git_worktree` modes in `_enforce_branch_jail_file_op`.
   - **SEC-8 (Jailed Command Escape Hardening):** Unconditionally denies `${env:...}` / `$env:...`, bare `~`, `git -c`, `subst`, `reg`, `schtasks`, `netsh`, `sc.exe`, `tar -C`, PowerShell dot-sourcing (`. script.ps1`), and inline `python -c` / `node -e` inside jailed shells.
   - **SEC-9 (Build-Manifest Edit Smuggling Block):** Rejects jailed `patch_verify` calls that mutate build/test manifests (`package.json`, `conftest.py`, `pyproject.toml`, `setup.py`, `setup.cfg`, `Cargo.toml`, `build.rs`, `build.gradle*`, `settings.gradle*`, `CMakeLists.txt`, `Makefile`, `justfile`) while executing a non-`dry_run` build/test runner.
   - **SEC-10 (Media Leading-`-` & Oracle Archive Bounds):** `quota_media_sheets.py` resolves absolute paths via `safe_abs_path_no_leading_dash()` (preventing `ffmpeg` option injection) and anchors `SHEETS_DIR` next to `QUOTA_GUARD_STATE_DB` when set; `ace_ext_oracle.py` enforces zip-bomb (`4 MiB`/entry, `100x` ratio, `200,000` entries), traversal, and JVMS §4 bounds checks, and parses Python `.whl`/`.pyi` strictly via `ast.parse()` (`0` imports).

### 3.2 `ace_vm` Host-Broker & Worker Sandbox Isolation

1. **Win32 Job-Object + PEP 578 Guest Worker:**
   - Guest scripts run inside a dedicated Python worker bound to a Win32 Job Object with `ActiveProcessLimit = 1`, `ProcessMemoryLimit = 256 MiB`, `JobMemoryLimit = 256 MiB`, and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
   - `SAFE_IMPORTS` removes reflection/execution gadgets (`operator`, `string`, `dataclasses`, `typing`), host globals (`_py_builtins`, `sys`, `io`) are scrubbed before guest execution, and a permanent PEP 578 `sys.addaudithook` blocks `open`, `os.*`, `subprocess.*`, `socket.*`, `ctypes.*`, `winreg.*`, `shutil.*`, unauthorized `import`, and nested `compile`/`exec`.
   - Any `SecurityError` or audit violation forces immediate worker termination (`keep_worker = False`) to prevent worker pool poisoning.
2. **Host-Broker Path, Junction, CoW Overlay & Tombstone Enforcement (`G.*` and `S.*`):**
   - Every walked directory and every opened file passes `_is_reparse_or_link()` and `os.path.realpath()` prefix verification with zero cache bypass.
   - Active CoW branches present a unified overlay (`jail_root` over `repo_root`) while strictly enforcing `.ace_tombstones.json` across **both `G.*` (`G.files`, `G.contracts`, `G.count`, `G.mixin_audit`, `G.includes`) and `S.*` (`S.read`, `S.files`, `S.grep`, `S.symbol`, `S.json_load`)**.
   - `_norm_tombstone_key()` mirrors Windows NTFS filename canonicalization by lowercasing paths and stripping trailing dots and spaces per path segment — preventing tombstoned files from leaking through variants such as `DELETED.PY`, `deleted.py.`, `deleted.py `, `./sub/NESTED.PY.`, absolute `repo_root` paths, or direct reads of `.ace_tombstones.json`.
   - `quota_guard.py` pins `branch_id` on jailed sessions across **all** `mcp_ace_vm` modes (`query` and `patch`) and denies `mode="patch"` on `readonly` branches.
3. **File Caps & ReDoS Subprocess Isolation:**
   - Host-broker scans enforce a `2 MiB` (`2,097,152 B`) per-file size limit and skip binary files containing NUL (`\x00`) bytes in the first `8 KiB`.
   - `G.count(..., regex=True)` enforces static guardrails (`len(pattern) <= 512`, `max_line_len = 16,384`, and `REGEX_REDOS_BLOCKED` rejection of nested quantifiers) **and** executes regex matching inside a separate `python -I -S` child worker (`CREATE_NO_WINDOW`) with a hard `1.5 s` wall-clock timeout kill (`truncated_timeout=True`, `worker_killed=True`). Even adversarial polynomial or obfuscated catastrophic backtracking patterns cannot freeze the MCP server or host broker.
4. **Artifact Output Containment (`C.write_artifact`):**
   - Restricted strictly to non-executable text/data extensions (`.md`, `.txt`, `.json`, `.csv`) inside the caller's own conversation scratch directory or `%TEMP%\ace_vm_artifacts\`, explicitly denying `%TEMP%\agy_quota_guard`, `%TEMP%\ace_branches`, other conversations' directories, and all executable/script extensions.

### 3.3 C++20 <-> Python Fail-Closed Parity, Edge Hardening & Corrupt-DB Self-Heal (SEC-4 / SEC-5)

1. **Byte-Exact Canonical UTF-8 SHA-256 Loop Hashing:**
   - C++20 `SerializeCanonicalJsonUtf8` and Python `json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))` produce 100% byte-identical SHA-256 digests across ASCII, Cyrillic, CJK, emoji, UTF-16 surrogate pairs, control escapes, unsorted Unicode keys, `-0`, arbitrary-precision integers, and `run_command` `"toolSummary"` stripping.
2. **Strict Fail-Closed Delegation (`DELEGATE_PY:*`, SEC-4):**
   - `quota_guard_fast.exe` **never** guesses on ambiguous inputs. It immediately delegates to Python `quota_guard.py` on:
     - Any floating-point JSON number token (`.`/`e`/`E` -> `DELEGATE_PY:float_arg_hash`)
     - Invalid UTF-8 sequences (`MB_ERR_INVALID_CHARS` / `WC_ERR_INVALID_CHARS` -> `DELEGATE_PY:invalid_utf8`)
     - Invalid or lone UTF-16 surrogate escapes (`DELEGATE_PY:invalid_surrogate`)
     - 64-bit integer overflow (`DELEGATE_PY:int64_overflow`)
     - Duplicate JSON object keys (`DELEGATE_PY:duplicate_json_key`) or objects exceeding 512 keys (neutralizing quadratic DoS)
     - Non-string guard fields or non-boolean `write_file.Overwrite` (e.g. string `"true"`)
     - Missing/incomplete Turn-0 `transcript_full.jsonl` line 0 (`jail_line0_checked` stays `0` until a complete `\n`-terminated JSON line 0 confirms no `[ACE_BRANCH_JAIL:]` tag; `send_message` delegates fail-closed on missing line 0)
     - Jailed sessions (`has_branch_jail != 0`) on `mcp_ace_exec`, `edit_file`, `write_file`, `run_command`, or `mcp_ace_vm` with omitted/mismatched `branch_id`, and unknown/read-only caller privileges (`caller_is_ro != 0`)
3. **Atomic Corrupt-DB Triplet Self-Heal (SEC-5) & Double Stale-Worker CAS Guard:**
   - On `SQLITE_CORRUPT` or `SQLITE_NOTADB` (whether caused by corrupted `state.db` header OR corrupted `-wal` frames), `quota_guard_fast.exe` closes handles, atomically quarantines/removes the full triplet (`state.db` -> `state.db.corrupt.<ts>`, `state.db-wal` -> `state.db-wal.corrupt.<ts>`, `state.db-shm` -> unlink, keeping max 3 `.corrupt.*` files), rebuilds fresh WAL `user_version = 12` schema, and retries cleanly in 1 call (with automatic Admin Mode and UltraCode session/mission/workstream/hypothesis rehydration from durable `ace_state.db`).
   - Async post-edit diagnostics check `mutated_at_ns` before spawning any subprocess AND enforce `WHERE cid = ? AND norm_path = ? AND mutated_at_ns = ?` on final `UPDATE`, preventing stale workers from overwriting newer edits.

### 3.4 Admin Mode Workspace Ownership Contract & `SEC-11A..11E` (100% C++20 <-> Python Parity)

When `autonomy.mode == "admin"` (and completely inert with `0` overhead in `request_review`, `default`, `auto`, and `turbo`), both `quota_guard_fast.cpp` and `ace_admin.py` / `quota_guard.py` enforce five fail-closed workspace boundary rules:

1. **`SEC-11A` — Immutable OS Elevation Block (`forbid_os_elevation = true`):** Hardcoded non-overridable across C++20, Python, and SQLite (`CHECK (forbid_os_elevation = 1)`). Config tampering (`"forbid_os_elevation": false`) is coerced back to `true` and rejected by `set_scope()`. Denies `runas`, `sudo`, `gsudo`, `doas`, `pkexec`, `-Verb RunAs`, `ShellExecute.*runas`, `schtasks /rl highest`, `net localgroup administrators`, `takeown`, `bcdedit`, `reg add/delete HKLM`, `Set-ExecutionPolicy LocalMachine`, UAC auto-elevate binaries (`fodhelper`, `eventvwr`, `sdclt`, `computerdefaults`), and COM elevation monikers after quote/caret/backtick normalization.
2. **`SEC-11B` — Fail-Closed Workspace Containment:** Denies all mutations when `authorized_roots` is empty, rejects `..`/tilde/UNC/`\\?\`/ADS/reserved Win32 names, rejects NTFS junctions/reparse points on target or ancestor segments (delegating ambiguous/relative paths to Python `realpath` + `is_reparse_or_link`), fails closed to `force_ask` on obfuscated PowerShell (`-EncodedCommand`/`-enc`/`iex`/`Invoke-Expression`), allows safe non-executable artifacts (`.md`/`.txt`/`.json`/`.csv`/`.svg`) strictly inside the active conversation's own `artifactDirectoryPath`, and emits official `auto_approve` strictly for verified in-workspace operations (always yielding to host `Deny`/`Ask` rules).
3. **`SEC-11C` — Immutable Protected Host Paths & Host Tampering:** Unconditionally denies writes/edits/deletes targeting `%USERPROFILE%\.gemini\config\{AGENTS.md,hooks.json,mcp_config.json,quota_guard_config.json,config.json,.antilimity_profile_files.json}`, `%USERPROFILE%\.gemini\config\{scripts,rules,skills,workflows,plugins}\**`, `%WINDIR%`, `Program Files*`, `ProgramData`, `~/.ssh`/`~/.aws`/`~/.gnupg`/`~/.kube`, `~/.gitconfig`, Windows Startup, `hosts`, custom `protected_paths`, and host network/DNS/service/proxy commands (`netsh`, `Set-DnsClientServerAddress`, `sc config/delete/stop`, `Stop-Service`, `Internet Settings`).
4. **`SEC-11D` — Git Push Consent & Pre-Destructive Checkpoint Gate:** Auto-approves local in-workspace git (`status`/`diff`/`add`/`commit`/`branch`/`checkout`/`stash`/`log`/`revert`) when `allow_local_git = true`, forces `force_ask` on any `git push` (incl. `--force`/`-f`/`--force-with-lease`/`--mirror`/`--delete`) when `require_consent_for_external_push = true`, and denies `git reset --hard` / `git clean -fd*` unless a fresh checkpoint (`age <= 120s`) exists in `admin_checkpoints`.
5. **`SEC-11E` — Anti-Self-Elevation Gate:** Routes `mcp_ace_admin` through `PreToolUse` and forces `force_ask` whenever the model attempts `action="set_mode"` (targeting `"admin"`) or `action="set_scope"`, preventing silent self-elevation or root widening. Direct user clicks inside `ui://antilimity/admin-panel.html` call the hidden `_UI_NONCE`-authenticated app-only `admin_ui_action` bridge (`_meta.ui.visibility: ["app"]`).

### 3.5 UltraCode Local Permissions Orthogonality & Workstream Lock Contract (`SEC-12A..12C`)

UltraCode operates as an **intelligence & orchestration layer strictly orthogonal to Local Permissions** across all 5 permission modes (`request_review`, `default`, `auto`, `turbo`, `admin`), enforced identically in C++20 (`quota_guard_fast.cpp`), Python (`quota_guard.py` / `ace_ultracode.py`), and SQLite WAL v12:

1. **`SEC-12A` — Immutable Zero-Permission-Elevation Invariant (`never_elevate_permissions = true`):** Hardcoded non-overridable across C++20, Python, and SQLite (`CHECK (never_elevate_permissions = 1)`). Config tampering (`"never_elevate_permissions": false`) is coerced back to `true` and rejected by `set_ultracode_enabled()`. `auto_approve` is emitted **strictly and exclusively** when `autonomy.mode == "admin"`; UltraCode never modifies `Request Review / Default / Auto / Turbo / Admin` rules or weakens `SEC-11A..11E`.
2. **`SEC-12B` — Anti-Self-Toggle & Cross-Axis Mutation Guard:** Routes `mcp_ace_ultracode` and `mcp_ace_ultracode_ui_action` through `PreToolUse` in ALL 5 modes and both UltraCode states:
   - Unconditionally denies model calls to `ultracode_ui_action` / `mcp_ace_ultracode_ui_action` (and `admin_ui_action` / `mcp_ace_admin_ui_action`).
   - Unconditionally denies any `mcp_ace_ultracode` call passing Local Permissions keys (`mode`, `autonomy_mode`, `authorized_roots`, `add_roots`, `remove_roots`, `protected_paths`, `forbid_os_elevation`, or `never_elevate_permissions=false`).
   - Forces `force_ask` on model-initiated `set_enabled` / `on` / `off` / `set_policy` / `set_config` actions, while allowing direct user toggles inside `ui://antilimity/admin-panel.html` via `_UI_NONCE`-authenticated `admin_ui_action`.
3. **`SEC-12C` — Runtime Workstream File-Ownership Lock Guard:** Fast-exits with `0` SQLite queries when `!ultracode.enabled || !workstream_lock_enforcement`. When active, intercepts mutating tools (`edit_file`, `write_file`, `mcp_ace_exec(patch_verify)`, `mcp_ace_vm(patch)`), normalizes target repo-relative paths, and deterministically **denies** edits matching another worker's `running` `read_write` workstream glob (`GlobMatchPosixCI` <-> `_glob_match_ci`), directing callers to `mcp_ace_ultracode(action='replan')` or wave merge.

---

## 4. Threat Model Summary

| Threat Vector | Primary Controls | Verification |
| :--- | :--- | :--- |
| Arbitrary command execution & build-manifest smuggling via `patch_verify` | Positive bare-exe & unclustered flag allowlist, `PATH`-outside-root resolution, `javac -proc:none`, `@argfile` block, SEC-9 manifest tamper block | `85` core + `105` endurance `SEC-1..10` vectors (`test_core_and_security.py`, `test_v012_endurance_and_gates.py` E9) |
| Admin Mode OS elevation, out-of-workspace escape, host tampering, unconsented push & LLM self-elevation | `SEC-11A..11E`: immutable `forbid_os_elevation=true`, fail-closed root lock, immutable protected paths, `git push` `force_ask`, pre-destructive checkpoint gate, `mcp_ace_admin` `force_ask` | `40+` `SEC-11A..11E` C++20 <-> Python parity vectors (`test_v013_admin_mode.py` A2/A3) |
| UltraCode permission escalation, cross-axis mutation, model self-toggle & intra-swarm edit collisions | `SEC-12A..12C`: immutable `never_elevate_permissions=true` (`CHECK`), `0` `auto_approve` outside Admin, cross-axis `deny`, self-toggle `force_ask`, active workstream write-lock `deny` | `120`-check `5 x 2` orthogonality matrix + workstream lock C++20 <-> Python parity (`test_v014_ultracode.py` U4/U6) |
| Runaway anti-stall / Blind-Spot Audit `Stop` hook loops or subagent interference | Hard caps (`<= 1` UltraCode audit, `<= 2` combined `Admin + UltraCode`), `T0`/`T1` skip, step CAS guard, strict `{}` on `USER_CANCELED`, `MAX_*`, `[ADMIN_BLOCKED:]`, `[ULTRACODE_BLOCKED:]`, `COMPLETE`, `BLOCKED`, subagents & swarm (`cid != root_cid`) | `Stop` hook EN+RU, Blind-Spot Audit & exemption suites (`test_v013_admin_mode.py` A5, `test_v014_ultracode.py` U5) |
| Path traversal / tilde / NTFS junction / ADS escape | `validate_safe_rel_or_abs_path`, `_is_reparse_or_link`, `realpath` on all ancestors & discovery subtrees, tilde/ADS/device rejection across 4 layers | Automated junction/tilde/ADS/device parity probes |
| Branch CoW tombstone leakage on Windows NTFS | `_norm_tombstone_key` case-fold + trailing-dot/space stripping across both `G.*` and `S.*` | Automated 15-variant tombstone leak suite |
| Zip-bomb / archive traversal / malformed `.class` in Oracle 2.0 | `MAX_ARCHIVE_ENTRIES`, `MAX_ENTRY_BYTES`, `MAX_COMPRESSION_RATIO`, traversal block, bounded JVMS §4 parser, `ast.parse`-only Python oracle | Automated zip-bomb, traversal & fuzz probes (`E5`) |
| Catastrophic ReDoS & VM pool RAM exhaustion | Static nested-quantifier filter + `1.5 s` hard-killed `python -I -S` child worker + `BoundedSemaphore(4)` + `192 MiB` recycle + `2 MiB`/binary cap | Automated ReDoS kill & 4-worker pool stress probes |
| Guest VM sandbox breakout | Win32 Job Object (`256 MiB`, `ActiveProcessLimit=1`), stripped `SAFE_IMPORTS`, PEP 578 audit hook, worker kill on violation | Automated sandbox breakout probes |
| C++20 fast-path policy bypass | Fail-closed `DELEGATE_PY:*` on floats, surrogates, duplicate keys, tilde/device/ADS, unknown `caller_is_ro`, omitted `branch_id` | Live C++20 binary parity matrix |
| Stale async edit diagnostics race | `GetSystemTimePreciseAsFileTime` + SQLite monotonic `mutated_at_ns` + exact `WHERE` guard | Parallel collision & stale-worker probes |
| Supply-chain / hidden network exfiltration / UI CSP escape | Zero network DLLs in 3-DLL PE IAT, default-deny CSP (`default-src 'none'`) single-file HTML panel (`< 56 KiB`), `_UI_NONCE` auth, strict `plugin.json` schema, 2s local MSVC rebuild, `self_check` version gate | PE32+ IAT check, hygiene script, `test_v013_admin_mode.py` A6 & `test_v014_ultracode.py` U6 |

---

## 5. Reporting Security Issues

If you discover a sandbox escape, path-jail bypass, or hook-parity bug:

1. **Do not** open a public issue containing an unpatched exploit payload.
2. Report it via the repository's **GitHub Security Advisories** ("Report a vulnerability") with a minimal reproduction script, Python version, and Windows build number.
3. All confirmed security fixes will ship with a permanent regression case in `tests/test_core_and_security.py`.
