# Changelog

All notable changes to **AntiLimity** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-09

Initial public release of **AntiLimity** (`ACE v8.0` + `QuotaGuard v8.0`): local semantic MCP engine and native C++20 hook dispatcher for Google Antigravity, reducing weighted quota consumption by `2.2x–3.9x` on multi-module codebases without model downgrades, reasoning limits, or IDE binary patching.

### Added

- **Consolidated ACE v8.0 MCP Server (`payload/scripts/ace_mcp.py` v8.0.0):**
  - 6 eager tools (`read`, `grep`, `graph`, `exec`, `memory`, `vm`) in an exact **`3,319 B`** compact wire schema (`-167 B` vs prior generation) plus 2 lazy tools (`branch`, `media`, `0 B` Turn-0 overhead).
  - Hard global transport invariant `MAX_MCP_UTF8_BYTES = 9,600` preventing Antigravity's `10,240 B` silent middle-truncation across all tools and exception handlers.
  - Adaptive `<= 9,200 B` per-item/per-query/per-spec budgeting across `read(items)`, `grep(queries)`, and `graph(bundle)` (`0` `@h:xx` spill spirals during batched exploration).
- **Tree-sitter Typed Contract Cards & Comment-Aware Search (`ace_contracts.py`, `ace_fts.py`):**
  - `read(mode="contract")` emits full typed signatures, visibility/storage modifiers (`public`/`private`/`protected`/`static`/`final`/`volatile`/`abstract`/`synchronized`), all fields and annotations, `<clinit>` hazards, and `[MIXIN:REGISTERED/UNREGISTERED]` status.
  - Gemini-safe `items: string[]` batch DSL under `root` (`rel@contract`, `rel::Symbol`, `rel:start-end`, plus `:contract` and `#Symbol` aliases).
  - Automatic Enclosing-Symbol Breadcrumbs and explicit `[CLAMPED]` markers on every `read(mode="lines")` slice.
  - Automatic `[comment]` tagging alongside enclosing-symbol tags on `grep(queries)` matches.
- **AST Semantic Graph & Cross-Ecosystem Manifest (`ace_graph.py`, `ace_contracts.py`):**
  - Source-tree-aware directory filtering (skipping `target`/`build`/`dist`/`out`/`bin`/`obj` only outside `src/` so `src/.../target/*` packages are preserved) and full modifier retention.
  - `graph(action="manifest")` generating compact (`<= 4,500 B`) cross-ecosystem manifests, mixin registries (including nested `$` classes and plugin rules), transitive GLSL `#include` DAGs, and AST-annotated test inventories with 100% parity pure-Python fallback.
- **Pure-Python Stdlib `JVMS §4` External-Type Oracle (`ace_ext_oracle.py`):**
  - Zero-`javap`, zero-LSP binary `.class`/`.jar`/`.jmod` constant-pool & descriptor parser with per-repo SQLite caching (`~0.33 ms` warm in-process lookup; `3.4–6.6 ms` over stdio JSON-RPC) and automatic JDK/Gradle/Maven discovery.
- **Zero-FP Deterministic Report Verifier (`ace_verify.py`):**
  - Explicit on-demand `graph(action="verify")` with lazy cited-files-only SQLite lookup, mandatory live `os.path.isfile()` disk liveness checks, CommonMark backtick/tilde/4-space code-block masking, hierarchical heading & bilingual EN/RU qualifier awareness, and 7 aligned `HARD_ERROR_CODES` (`0/10` EN/RU FP, `0/5` ACE doc FP).
- **Atomic `patch_verify`, Inline-Symbol `diagnose`, & CoW Branch Workflows (`ace_mcp.py`, `ace_vm.py`, `ace_branch.py`, `ace_branch_runner.py`):**
  - `exec(action="patch_verify")` applying multi-file edits atomically with on-demand CoW branch staging, UTF-8 BOM & per-line CRLF/LF preservation, allowlisted verification execution, and guaranteed SHA-256 rollback on failure/timeout.
  - `exec(action="diagnose")` automatically inlining enclosing AST symbol bodies for failing `file:line` stacktrace/compiler diagnostics inside `<= 9,200 B`.
  - Disjoint `stdout#<n> |` line prefixing in `exec(action="slice")`.
  - Detached `git worktree` and non-Git CoW staging branches with 3-way merge and 6-gate merge verification.
- **Self-Healing Sandboxed Python VM (`ace_vm.py`):**
  - Win32 Job-Object + PEP 578 `sys.addaudithook` guest worker emitting the full `G/S/P/C/H` API Card on AST policy rejections.
  - Backward-compatible `G.mixins()` `SymSet` plus host-broker `G.mixin_audit()`, `G.files()`, `G.contracts()`, `G.includes()`, and `G.count()`.
- **Proof-Carrying State Capsules (`PCSC v2`, `ace_pcsc.py`) & `BufferedAceStatePool` (`ace_common.py`):**
  - Promotes 100% of `seen_files` (`lines`/`symbol`/`contract`/`read_file`/`outline`) to exact `[Lstart-Lend]` + `body_sha1` anchors, removes duplicate JSON from Markdown, writes the full capsule atomically to disk, and enforces a strict `<= 9,400 B` inline MCP summary.
  - Zero-LLM-token out-of-band conversation recovery (`ace_pcsc.py extract <cid>`).
  - Persistent single-writer SQLite WAL pool with retry-safe `ROLLBACK` batch retention and per-thread-local `PRAGMA data_version` read caching.
- **QuotaGuard v8.0 Native C++20 Dispatcher (`payload/scripts/src/quota_guard_fast.cpp`, `quota_guard_fast.exe`, `quota_guard.py`):**
  - Static-CRT `/MT` x64 dispatcher (`p50 ~14.1 ms` `PreToolUse`, `~14.8 ms` `PreInvocation`, `~30.0 ms` `PostToolUse`).
  - Velocity-aware predictive pre-cliff telemetry reading `transcript_full.jsonl` (`1 MiB` tail), persisting rolling velocity deltas in SQLite, enforcing Guardrail #2 post-`CHECKPOINT` compaction resets, and emitting strictly non-blocking L1/L2 advisories (`512k` unlocked).
  - Detached async `PostToolUse(edit_file)` syntax validation piggybacking only real syntax errors into `PreInvocation.injectSteps` (`0` tokens when clean).
  - Universal `write_file` + `send_message` final-turn co-batching support and non-blocking `read_file` batch advisories.
- **Portable Windows Installer, Auditor & Release Pipeline:**
  - Interactive and silent installer (`installer/install.bat`, `installer/install.ps1`) supporting **`[1] Clean Engine`** (minimal ACE instructions without opinionated persona rules) and **`[2] Engineer Profile`** (full engineering ruleset) with automatic timestamped pre-install backups, auto-compile via MSVC when installing from raw `git clone`, and automatic pure-Python hook fallback.
  - Clean full rollback uninstaller (`installer/uninstall.bat`, `installer/uninstall.ps1`).
  - Local read-only quota telemetry auditor (`installer/check_quota_audit.bat`, `agy_quota_audit.py`).
  - 100% source-only Git repository paired with automated GitHub Actions release packaging (`AntiLimity-v0.1.0-win64.zip` + `SHA256SUMS.txt`) bundling prebuilt static-CRT `quota_guard_fast.exe` and relocatable offline `vendor_py312` (`14` Tree-sitter grammars for CPython 3.12 x64, zero `pyvenv.cfg`).

### Security

- Enforced strict positive unclustered executable/flag allowlists, system-`PATH`-only resolution outside jail/repo, `javac @argfile` blocking everywhere, mandatory `javac -proc:none`, and recursive discovery reparse/junction subtree scans across both `quota_guard.py` and `ace_vm.py` (`57/57` red-team attack vectors blocked with zero divergence).
- Hardened `ace_vm` host broker with mandatory `_is_reparse_or_link` + `realpath` verification on every walked dir and file, Windows case-insensitive + trailing-dot/space `.ace_tombstones.json` enforcement across both `G.*` and `S.*`, `2 MiB`/binary caps, and a hard-killed `1.5 s` `python -I -S` subprocess worker neutralizing ReDoS in `G.count(regex=True)`.
- Verified 100% byte-exact C++20 <-> Python canonical UTF-8 SHA-256 loop-breaker parity and fail-closed `DELEGATE_PY:*` delegation on floats, invalid surrogates, duplicate JSON keys, non-string guard fields, jailed `branch_id` mismatches, and unknown `caller_is_ro`.
- Added monotonic `GetSystemTimePreciseAsFileTime` + `WHERE cid=? AND norm_path=? AND mutated_at_ns=?` stale-worker guards on async `PostToolUse(edit_file)` diagnostics.
- Verified static-CRT 3-DLL PE32+ import surface (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`) with zero network DLLs, zero hardcoded user paths, and zero IDE binary patching.
- Verified full portability on Windows paths containing spaces and Unicode/Cyrillic characters, plus zero-crash stdlib fallback on Python 3.11 / 3.13 / 3.14 and dynamic Visual Studio discovery in `payload/scripts/src/build_fast.bat`.
- Added per-path SQLite WAL initialization and `BEGIN IMMEDIATE` backoff wrappers (`connect_sqlite_wal`, `sqlite_write_immediate`) across `ace_common.py`, `ace_contracts.py`, and `ace_ext_oracle.py`, eliminating concurrent `SQLITE_BUSY` races under parallel MCP worker threads.

[0.1.0]: https://github.com/Fitals/AntiLimity/releases/tag/v0.1.0
