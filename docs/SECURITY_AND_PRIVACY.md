# Security & Privacy Architecture

AntiLimity (`v0.1.0`) is designed under a **100% local, zero-telemetry, defense-in-depth** security model. Every claim in this document is verifiable directly in the repository source code and enforced by automated adversarial regression tests (`tests/test_core_and_security.py`).

---

## 1. Local-Only & Official Extensibility Guarantees

- **Zero IDE Binary Modification:** AntiLimity installs strictly inside Antigravity's official user configuration directory (`%USERPROFILE%\.gemini\config\`) via `hooks.json`, `mcp_config.json`, `quota_guard_config.json`, `AGENTS.md`, `skills/`, `rules/`, `workflows/`, and `scripts/`. It **never** patches, injects DLLs into, or alters `language_server_windows_x64.exe` or any Antigravity binary.
- **Zero Network Telemetry & Zero External API Calls:** Neither `quota_guard_fast.exe` nor any Python module in `payload/scripts/` opens outbound sockets, collects analytics, checks for remote updates, or transmits code/prompts/metadata off-machine.
- **Local-Only State Storage:** All caches and telemetry databases live strictly on local disk:
  - `%USERPROFILE%\.gemini\config\scripts\ace_cache\ace_state.db` (handles, `seen_files`, `file_mutations`, `handoff_capsules`, branch metadata)
  - `%USERPROFILE%\.gemini\config\scripts\ace_cache\{graph,fts,contracts,ext_oracle}_<repo_id>.db` (LRU-pruned per-repository caches, capped at `250 MiB` / `12` repos)
  - `%TEMP%\agy_quota_guard\state.db` (hook loop history, rolling pre-cliff telemetry, pending async syntax diagnostics)
  - `%TEMP%\ace_branches\` (temporary CoW branch staging directories)
- **Secret Redaction:** `ace_branch.py` and `ace_pcsc.py` scrub common credential patterns (`ya29.*`, `Bearer *`, `sk-*`, `gh[pousr]_*`, `AIza*`, `oauth_token`, `access_token`, `refresh_token`, `api_key`, `client_secret`, `password`, `cookie`) before persisting logs or handoff capsules.
- **No Silent Write Blocking:** Report verification (`ace_verify.py`) is strictly on-demand via `mcp_ace_graph(action="verify")`. AntiLimity never registers a blocking `PreToolUse(write_file)` gate that suppresses or rewrites user/agent output files.

---

## 2. Static-CRT Native Binary Transparency (`quota_guard_fast.exe`)

The Git repository commits **100% pure, auditable source code** (zero `.exe`, `.pyd`, or `.dll` binaries in Git — see `payload/scripts/README_BINARIES.md`). The prebuilt native hook dispatcher `quota_guard_fast.exe` shipped inside GitHub Release archives (`AntiLimity-v0.1.0-win64.zip`, accompanied by `SHA256SUMS.txt`) is built transparently by GitHub Actions (`.github/workflows/ci.yml`) from `payload/scripts/src/quota_guard_fast.cpp` using `payload/scripts/src/build_fast.bat` with strict MSVC static-CRT flags:

```bat
cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 /Fo"%OBJ%" "%SRC%" /link /OUT:"%OUT%" winsqlite3.lib bcrypt.lib
```

### Verifiable 3-DLL PE32+ Import Surface

Inspecting the PE32+ Import Address Table (IAT) of `quota_guard_fast.exe` (enforced automatically in CI via `python -B scripts/check_repo_hygiene.py --check-exe <exe>`) shows **only three Windows inbox system DLLs**:

| Imported DLL | Purpose |
| :--- | :--- |
| `winsqlite3.dll` | Windows inbox SQLite3 engine for WAL-mode `state.db` and `ace_state.db` access |
| `bcrypt.dll` | Windows CNG (`BCryptHashData`) SHA-256 canonical argument hashing |
| `KERNEL32.dll` | Standard Win32 file, process, high-resolution time (`GetSystemTimePreciseAsFileTime`), locale case-folding (`LCMapStringEx`), and path (`GetModuleFileNameW`, `GetEnvironmentVariableW`, `CreateProcessW`) APIs |

- **Zero VC++ Redistributable dependencies** (`VCRUNTIME140*`, `MSVCP140*`, `ucrtbase.dll` are statically linked via `/MT`).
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
    Slow["Layer 2: Python quota_guard.py\nBranch Path-Jail | RO Subagent Enforcement | 57-Vector Cmd Guard"]
    MCP["Layer 3: ace_mcp.py + ace_vm.py Host Broker\nAtomic patch_verify | Reparse/Junction Block | CoW Tombstones"]
    Worker["Layer 4: Isolated Subprocess Workers\nWin32 Job Object (256 MiB, ActiveProcessLimit=1)\nPEP 578 sys.addaudithook | 1.5s Hard-Killed ReDoS Worker"]

    Call --> Fast
    Fast -->|"DELEGATE_PY:* (Fail-Closed)"| Slow
    Fast -->|"Proven Safe Fast-Pass"| MCP
    Slow -->|"Deny (Policy Violation)"| Block["Blocked with Explicit Reason"]
    Slow -->|"Allow / Pin branch_id"| MCP
    MCP --> Worker
```

### 3.1 `exec(action="patch_verify")` Security Boundary (`57/57` Attack Vectors Blocked)

Both `quota_guard.py` (dedicated `action == "patch_verify"` branch inside `PreToolUse`, never falling through to default `else:`) and `ace_vm.AtomicPatchAndVerify` enforce identical validation rules with **zero divergence** verified across `57/57` adversarial red-team payloads:

1. **Strict Positive Executable & Unclustered Flag Allowlist:**
   - Allowed executable families (strictly bare names — **no** slashes, backslashes, drive letters, or `..` in `tokens[0]`):
     - `python` / `python3` / `python.exe` **only** with `-m {unittest, pytest, py_compile}` (`python -c` and arbitrary scripts are rejected).
     - `javac` / `javac.exe` **only** with mandatory `-proc:none` (disabling compile-time annotation-processor code execution).
     - `cargo` / `cargo.exe` **only** with `check` or `test`.
     - `go` / `go.exe` **only** with `test`.
     - `npm` / `npm.cmd` **only** with `test` (strict script identifier regex).
   - Explicitly blocks shell interpreters (`cmd`, `powershell`, `pwsh`, `bash`, `sh`, `zsh`, `wsl`, `wscript`, `cscript`, `mshta`, `rundll32`, `reg`, `schtasks`, `certutil`, `bitsadmin`), shell/batch metacharacters (`&&`, `||`, `;`, `|`, `&`, `>`, `<`, `` ` ``, `\r`, `\n`, `$(`, `%`, `!`, `^`), clustered short flags (e.g., `-vssub_junc`), and code-execution flags (`pytest -p`/`-o`, `go --toolexec`/`--overlay`).
2. **System-`PATH`-Only Resolution Outside Jail and Repo:**
   - Resolves bare executables exclusively from absolute directories on `PATH` that lie **outside both `active_root` and `repo_root`**.
   - Neutralizes Windows `CreateProcessW` current-working-directory hijacking (e.g., a malicious `npm.cmd`, `cargo.exe`, or `python.exe` planted inside the repository or branch jail).
3. **`javac @argfile` Blocked Everywhere:**
   - Rejects any `@`-prefixed token anywhere in a `javac` invocation (including after `-d` or quoted forms), preventing indirect flag/path injection through compiler argument files.
4. **Reparse-Point / NTFS Junction Containment & Recursive Subtree Scan:**
   - `_is_reparse_or_link()` checks `os.path.islink`, `os.path.isjunction`, and Windows `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) via `os.lstat` / `GetFileAttributesW`, paired with `os.path.realpath()` containment on **every existing ancestor** of every edit path and path-like command argument (for both existing and newly created files).
   - Rejects drive-relative paths (`C:evil.py`), Windows device prefixes (`\\?\`, `\\.\`), NTFS Alternate Data Streams (`file.py:stream`), NUL bytes, and `..` escapes (except exact `go test ./...`).
   - Performs a recursive subtree scan (`_scan_no_reparse_subtree`) before `unittest` discovery flags (`-s`, `-t`, `-k`, `-p`, or implicit discovery) so hidden NTFS junctions nested inside the test tree cannot be traversed.
   - Enforces `iso_kind == "readonly"` denial and read-only subagent denial (`caller_is_ro != 0`).
5. **Atomic Writes & Guaranteed SHA-256 Rollback:**
   - Writes through a temporary file in the target directory followed by atomic `os.replace`, preserving original UTF-8 BOM and exact per-line `\r\n` / `\n` line endings.
   - Wraps apply + verify inside `try / except (TimeoutExpired, OSError, Exception)` with byte-exact SHA-256 restoration of every modified file and deletion of any newly created files on syntax error, test failure, timeout, or OS error.
   - In CoW branches, unstaged edits stage into `jail_root` while keeping the primary `repo_root` strictly untouched.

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

### 3.3 C++20 <-> Python Fail-Closed Parity & Concurrency Guards

1. **Byte-Exact Canonical UTF-8 SHA-256 Loop Hashing:**
   - C++20 `SerializeCanonicalJsonUtf8` and Python `json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))` produce 100% byte-identical SHA-256 digests across ASCII, Cyrillic, CJK, emoji, UTF-16 surrogate pairs, control escapes, unsorted Unicode keys, `-0`, and arbitrary-precision integers.
2. **Strict Fail-Closed Delegation (`DELEGATE_PY:*`):**
   - `quota_guard_fast.exe` **never** guesses on ambiguous inputs. It immediately delegates to Python `quota_guard.py` whenever it detects:
     - Any floating-point JSON number token (`.`/`e`/`E` -> `DELEGATE_PY:float_arg_hash`)
     - Invalid or lone UTF-16 surrogate escapes (`DELEGATE_PY:invalid_surrogate`)
     - Duplicate JSON object keys (`DELEGATE_PY:duplicate_json_key`)
     - Non-string guard fields (`mode`, `branch_id`, `path`, `last_user_input`, `transcript_path`)
     - Stdin exceeding `8 MiB` (`DELEGATE_PY:stdin_truncated`)
     - Jailed sessions where `mcp_ace_vm` omits or mismatches `branch_id`, or `mcp_ace_exec` / `edit_file` hits a jailed conversation
     - Unknown or read-only caller privileges (`caller_is_ro != 0`, default `-1` -> `DELEGATE_PY:exec_caller_ro_or_unknown` — never caching `caller_is_ro = 0` without verified write authority)
     - Transcript-head `[ACE_BRANCH_JAIL:]` tags or non-default `quota_guard_config.json` overrides
3. **Monotonic Stale-Worker Guard (`PostToolUse(edit_file)`):**
   - Stamps every edit with `GetSystemTimePreciseAsFileTime` wrapped in a SQLite `BEGIN IMMEDIATE` monotonic `MAX(?, COALESCE((SELECT MAX(mutated_at_ns) FROM ...), 0) + 1)` expression on `pending_edit_diags` and `ON CONFLICT(norm_path) DO UPDATE` on `file_mutations`.
   - Background syntax-check workers update results using `WHERE cid = ? AND norm_path = ? AND mutated_at_ns = ?`. If a newer edit supersedes an in-flight syntax check, the stale worker's `UPDATE` affects `0` rows and cannot poison subsequent turns with outdated errors.

---

## 4. Threat Model Summary

| Threat Vector | Primary Controls | Verification |
| :--- | :--- | :--- |
| Arbitrary command execution via `patch_verify` | Positive bare-exe & unclustered flag allowlist, `PATH`-outside-root resolution, `javac -proc:none`, `@argfile` block | `57/57` red-team parity tests (`quota_guard` == `ace_vm`) |
| Path traversal / NTFS junction / ADS escape | `_is_reparse_or_link` + `realpath` on all ancestors & discovery subtrees, drive-relative/ADS/device-path rejection | Automated junction/symlink/ADS probes |
| Branch CoW tombstone leakage on Windows NTFS | `_norm_tombstone_key` case-fold + trailing-dot/space stripping across both `G.*` and `S.*` | Automated 15-variant tombstone leak suite |
| Catastrophic ReDoS freezing MCP server | Static nested-quantifier filter + `1.5 s` hard-killed `python -I -S` child worker + `2 MiB`/binary cap | Automated exponential & polynomial ReDoS kill probes |
| Guest VM sandbox breakout | Win32 Job Object (`256 MiB`, `ActiveProcessLimit=1`), stripped `SAFE_IMPORTS`, PEP 578 audit hook, worker kill on violation | Automated sandbox breakout probes |
| C++20 fast-path policy bypass | Fail-closed `DELEGATE_PY:*` on floats, surrogates, duplicate keys, unknown `caller_is_ro`, omitted `branch_id` | Live C++20 binary parity matrix |
| Stale async edit diagnostics race | `GetSystemTimePreciseAsFileTime` + SQLite monotonic `mutated_at_ns` + exact `WHERE` guard | Parallel collision & stale-worker probes |
| Supply-chain / hidden network exfiltration | Zero network DLLs in 3-DLL PE IAT, open C++20 source + 2s local rebuild script, zero IDE binary patching | PE32+ IAT check & hygiene script |

---

## 5. Reporting Security Issues

If you discover a sandbox escape, path-jail bypass, or hook-parity bug:

1. **Do not** open a public issue containing an unpatched exploit payload.
2. Report it via the repository's **GitHub Security Advisories** ("Report a vulnerability") with a minimal reproduction script, Python version, and Windows build number.
3. All confirmed security fixes will ship with a permanent regression case in `tests/test_core_and_security.py`.
