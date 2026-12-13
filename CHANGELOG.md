# Changelog

All notable changes to **AntiLimity** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-13

Major reliability, precision, polyglot, and native performance release upgrading **AntiLimity** across all 7 architectural pillars while preserving `100%` full flagship model intelligence (`0 B` eager MCP wire schema growth, strictly `<= 3,316 B` across 6 eager tools, `MAX_MCP_UTF8_BYTES = 9,600`, zero IDE binary patching, zero network calls).

### Added

- **Guard-Enriched Contracts 2.0 & 15-Language Parity (`ace_contracts.py`, `ace_outliner.py`):**
  - Deterministic control-flow guard & early-exit summaries (`[guards: ...]`, capped at `<= 3`/method and `<= 180 B`/file at `level=0`) plus literal and `sysprop`/`env` `const_val` surfacing on constants across Java, Python, C/C++, TS/JS/TSX, Rust, Go, C#, Kotlin, Lua, and GLSL.
  - Explicit `@lines` batch DSL suffix (`rel:10-80@lines`) and unambiguous `explicit_mode` precedence: passing `mode="contract"` explicitly with `rel:start-end` renders a line-scoped AST contract instead of dumping raw file text, while omitting `mode` stays 100% backward-compatible with mixed-DSL batches.
  - AST-boundary smart overflow downgrade (automatically converting severely budget-capped code slices to guard-enriched contract cards) and zero-cold-build warm caller footers on `mode="symbol"` reads via `query_callers_if_warm()`.
  - Polyglot monorepo `graph(action="manifest")` discovering nested build descriptors (`go.mod`, `*.csproj`/`*.sln`, `pom.xml`, `build.gradle.kts`, `tsconfig.json`, `Makefile`), polyglot test suites, compact `DevFlags`, and reverse `Mixin Target -> Mixin` indexes on top of `ContractCache` (`contract_cache_v2`).
- **Zero-Blindspot Semantic Call-Graph & Cross-Language Module DAG (`ace_graph.py`, `ace_ext_oracle.py`, `ace_common.py`):**
  - Canonical `should_skip_dir()` adopted uniformly across all repository walkers so packages under `src/.../target/` are indexed with `100%` recall while top-level build outputs stay skipped.
  - FQN static call resolver (`ast_fqn_exact`), Java `::` / Rust `::` / callback `method_ref` tracking, method-level `OVERRIDES` edges with `query_overrides()` & `query_callers_if_warm()`, TS 2-hop barrel & `tsconfig.json` `paths` + CJS `require`, Rust `mod`/`use`/`impl Trait for Struct`, Go package/receiver/interface binding, and C/C++ `#include` DAGs.
  - First-class pure-Python stdlib fallback (`ast.parse()` for Python + comment/string-stripped lexical extraction for brace languages) delivering `>= 85%` recall and `>= 80%` precision with comment/string decoys on Python 3.10–3.14 without native Tree-sitter wheels.
  - File-level `os.scandir` `compute_repo_fingerprint()` guaranteeing instant invalidation on external NTFS/POSIX in-place edits, paired with handle-safe LRU + `180 s` idle TTL `HotRepoCacheRegistry` (`0 WinError 32` on Windows `shutil.rmtree`) and ephemeral `ZipFile` reads in `ace_ext_oracle.py`.
- **Self-Validating Persistent Repo World Model & Report Verifier 2.0 (`ace_common.py`, `ace_mcp.py`, `ace_verify.py`):**
  - `repo_world_snapshots` table in `ace_state.db` auto-seeded on `graph(map|manifest)` and validated in `< 0.1 ms` via pure-Python `read_git_head_fast()` + `compute_repo_fingerprint()` during `memory(action="brief", scope="repo")`, plus passive `[ACE invariant: ...]` surfacing on `read`.
  - Polyglot `ace_verify.py` across all 15 languages with 4 new zero-FP deterministic checks (`INNER_CLASS_SPAN_FOR_METHOD`, `SYMBOL_RANGE_BLEEDS_SIBLING`, `WRONG_FILE_LINE_COUNT`, `COMMENT_ONLY_CITE` / `AMBIGUOUS_BASENAME_CITE`).
- **Frictionless `ace_vm`, Polyglot `patch_verify`, Incremental CoW & Non-Spilling PCSC (`ace_vm.py`, `ace_branch.py`, `ace_pcsc.py`, `ace_mcp.py`):**
  - Pre-injected `collections`/`re`/`json`/`math`/`itertools`/`functools` in VM guest globals, `S.read_raw()` / `ReadResult.raw`, `G.guards()` / `G.overrides()`, concise API hints on `SecurityError`/`NameError`, and background daemon worker pre-warming with `180 s` idle TTL reaping.
  - Tier-1 instant offline `auto_check` (`.py`/`.json`/`.toml` + Tree-sitter AST across all languages), atomic `cmd="dry_run"` diff preview (`0` disk writes), context-window `_extract_error_sites` for Rust/Java/pytest/MSVC/clang/Go/TS diagnostics, and strict positive allowlists for `cargo clippy`, `go vet`, system-PATH `tsc --noEmit`, and `dotnet test/build --no-restore`.
  - Incremental `.ace_shadow_manifest.json` CoW overlay caching and lazy `branch` tool `verify_cmd` + `auto_merge` composite dispatch (`verify_and_maybe_merge()`).
  - Compact non-spilling `PCSC` capsules (`<= 8,400 B` inline) and `memory(action="brief", scope="HO2-...")` strictly capped at `<= 9,200 B` with `allow_spill=False` (`0` `@h:xx` spills).
- **Sub-10ms Native C++20 Expansion, Adaptive Quota Telemetry & 14-Language Async Diagnostics (`quota_guard_fast.cpp`, `quota_guard.py`, `agy_quota_audit.py`):**
  - Lazy Python resolution, single-open conditional-write RO `PreInvocation` fast-pass, progressive reverse tail scan, lazy `PostToolUse` DDL, full native paginated `read_file` overlap tracking, and native `pre_tool` routing for 5 additional high-frequency tools (`write_file`, `run_command`, `search_web`, `manage_task`, `send_message`).
  - Adaptive `user_version = 9` quota intelligence (`bpt_ema`, `prev_pending_bytes`, `exploratory_streak`, `jail_line0_checked`), direct single-shot L2 jump at `>= 188k` (eliminating L1+L2 double-fire), zero-IO tool-bloat attribution, and `PreInvocation`-computed exploratory streak advisory (`512k` remains unlocked).
  - Two-tier detached async post-edit diagnostics across BOTH `edit_file` and `write_file` for 14+ languages, including zero-spawn in-process C++20 `StrictJsonParser` for `.json` (`0` Python spawns) and macro-aware Tree-sitter AST checks with double `mutated_at_ns` CAS guards.
  - Health doctor & session comparison tooling: `installer/doctor.bat` and `agy_quota_audit.py --doctor [--fix] [--json]`, `--compare`, and `--tools`.
- **Zero-Data-Loss `v0.1.0 -> v0.1.1` Upgrade, Deterministic `MANIFEST.sha256` & Tier A Stress Suite (`installer/*`, `scripts/*`, `tests/*`):**
  - Non-destructive deep-merge of user `quota_guard_config.json` customizations during upgrade, isolated `ACE_CACHE_DIR` self-test (never wiping live `ace_state.db`), atomic Windows rename-swap for locked `quota_guard_fast.exe` and `MANIFEST.sha256`-gated `vendor_py312`, and `uninstall.ps1 -KeepMemory`.
  - Dedicated `tests/test_v011_stress_and_gates.py` covering all 9 Tier A acceptance gates (G1–G9), plus upgraded 7-scenario `tests/test_installer_e2e.py`.

### Changed

- Unified SQLite FTS5 indexing inside `AceFtsEngine` (`ace_fts.py`), eliminating duplicate `batch_fts_*.db` files (~50% cache disk reduction), fixing regex anchor extraction, and reserving inline space for omitted-file rollups on truncation.
- Compacted `read` headers (enclosing method cap raised from `4` to `12` with nested-class disambiguation, shared batch directory prefix factoring, `class_fields` omitted at `L1`).
- Tightened `scripts/check_repo_hygiene.py` to enforce unified `0.1.1` version consistency across configs, core scripts, native source, installers, profiles, docs, and SVGs, verify `vendor_py312/MANIFEST.sha256` integrity in release ZIPs, reject embedded `.pdb` debug paths in `quota_guard_fast.exe`, ban dirty `payload/scripts/ace_cache/` DBs, and block legacy internal labels.

### Fixed

- Eliminated `SQLITE_BUSY` drops under 16-way parallel process load via `busy_timeout=3000ms` + bounded jittered `BEGIN IMMEDIATE` retries, atomic `tool_history` check-and-insert, and idempotent concurrent `user_version 8 -> 9` migration.
- Added atomic `state.db` + `-wal` + `-shm` triplet corruption quarantine and 1-call WAL schema self-heal on `SQLITE_CORRUPT`/`SQLITE_NOTADB`.
- Fixed cross-thread SQLite close (`check_same_thread=False` on `connect_sqlite_wal`/`open_sqlite_wal`) so background `HotRepoCacheRegistry` reaping never leaks Windows handles.

### Security

- **SEC-1:** Shared fail-closed `ace_common.is_reparse_or_link()` and `has_unsafe_win_name_or_ads()`, plus Gate-4 TOCTOU re-verification of reparse points and `verify_patch_sha256` immediately before every write/unlink in `merge_branch`.
- **SEC-2:** Hardened `ace_branch._resolve_isolated_executable()` with `NoDefaultCurrentDirectoryInExePath=1` and strict companion-directory integrity verification across `gradlew`/`mvnw` AND `gradle/wrapper/*` / `.mvn/wrapper/*` (blocking in-jail `.\pytest.bat`, modified wrappers, staged trojan `gradle-wrapper.jar`, CWD hijacks, and in-repo `node_modules/.bin/tsc`).
- **SEC-3:** Switched `AtomicPatchAndVerify._run_auto_check()` and `.apply()` to `_build_safe_subprocess_env()`, stripping API keys, OAuth tokens, and cloud credentials from verification subprocesses.
- **SEC-4 / SEC-5 / SEC-6:** Added strict `MB_ERR_INVALID_CHARS`/`WC_ERR_INVALID_CHARS` UTF-8 validation, `int64` overflow delegation, 512-key JSON DoS cap, exact UTF-16 surrogate decoding, complete-line-0 `jail_line0_checked` Turn-0 guard, and explicit `/link /DEBUG:NONE /OPT:REF /OPT:ICF` flags preserving strictly 3 Windows inbox DLLs with zero `.pdb` path leaks.

## [0.1.0] - 2026-12-09

Initial public release of **AntiLimity** (`ACE` + `QuotaGuard`): local semantic MCP engine and native C++20 hook dispatcher for Google Antigravity, reducing weighted quota consumption by `2.5x–3.9x` on multi-module codebases without model downgrades, reasoning limits, or IDE binary patching.

### Added

- **Consolidated ACE MCP Server (`payload/scripts/ace_mcp.py`):**
  - 6 eager tools (`read`, `grep`, `graph`, `exec`, `memory`, `vm`) in a compact **`3,316 B`** wire schema plus 2 lazy tools (`branch`, `media`, `0 B` Turn-0 overhead).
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
- **Proof-Carrying State Capsules (`PCSC`, `ace_pcsc.py`) & `BufferedAceStatePool` (`ace_common.py`):**
  - Promotes 100% of `seen_files` (`lines`/`symbol`/`contract`/`read_file`/`outline`) to exact `[Lstart-Lend]` + `body_sha1` anchors, removes duplicate JSON from Markdown, writes the full capsule atomically to disk, and enforces a strict `<= 9,400 B` inline MCP summary.
  - Zero-LLM-token out-of-band conversation recovery (`ace_pcsc.py extract <cid>`).
  - Persistent single-writer SQLite WAL pool with retry-safe `ROLLBACK` batch retention and per-thread-local `PRAGMA data_version` read caching.
- **QuotaGuard Native C++20 Dispatcher (`payload/scripts/src/quota_guard_fast.cpp`, `quota_guard_fast.exe`, `quota_guard.py`):**
  - Static-CRT `/MT` x64 dispatcher (`p50 ~14.1 ms` `PreToolUse`, `~14.8 ms` `PreInvocation`, `~30.0 ms` `PostToolUse`).
  - Velocity-aware predictive pre-cliff telemetry reading `transcript_full.jsonl` (`1 MiB` tail), persisting rolling velocity deltas in SQLite, enforcing post-`CHECKPOINT` compaction resets, and emitting strictly non-blocking L1/L2 advisories (`512k` unlocked).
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

[0.1.1]: https://github.com/Fitals/AntiLimity/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Fitals/AntiLimity/releases/tag/v0.1.0
