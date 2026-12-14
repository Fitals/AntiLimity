# Changelog

All notable changes to **AntiLimity** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.4.1] - 2026-12-14

**Admin Mode Frictionless Autonomy & Unified `AntiLimity` Sidebar Panel Patch** — fixes real-world `PreToolUse` protocol prompts, false-positive `SEC-11B` command blocks, multi-project workspace lockouts, and duplicate sidebar panels observed after `v0.1.4`, while preserving `100%` of `v0.1.4`'s `3,294 B` eager MCP budget, `SEC-11A..11E`, `SEC-12A..12C`, and strict 3-DLL PE32+ purity.

### Fixed

- **Official Antigravity `PreToolUse` Wire Decision (`quota_guard_fast.cpp`, `quota_guard.py`, `ace_admin.py`):** Replaced the non-standard `"decision":"auto_approve"` wire output with Antigravity's official documented `"decision":"allow"` enum on `pre_tool`, `pre_tool_edit`, and `PreToolUse` so Antigravity IDE no longer falls back to manual user prompts in Admin Mode (`admin_sessions.auto_approved_count` telemetry and `SEC-12A` non-Admin `0` guarantees remain 100% intact; diagnostic `pre_tool_ace` reports `"decision":"allow","admin_auto_approved":true`). Expanded `hooks.json` (`install.ps1`) native `PreToolUse` coverage to 34 IDE tools including `replace_file_content`, `multi_replace_file_content`, `list_dir`, `find_by_name`, `grep_search`, `view_file`, `command_status`, `send_command_input`, `read_terminal`, `list_resources`, `read_resource`, `manage_subagents`, and `schedule`.
- **Automatic Active Workspace Inheritance (`quota_guard_config.json`, `ace_common.py`, `ace_admin.py`, `quota_guard_fast.cpp`):** Added `autonomy.strict_root_lock` (default `false`) so any valid workspace opened by the user in Antigravity IDE (`workspacePaths`) is automatically authorized alongside `authorized_roots` (while still strictly rejecting drive roots, system directories, `%USERPROFILE%`, `~\.gemini`, `%TEMP%`, and NTFS junctions/reparse points).
- **Eliminated 4 Real-World `SEC-11B` Shell False Positives (`quota_guard_fast.cpp`, `ace_admin.py`, `112/112` C++20/Python parity):**
  - Expanded `$env:TEMP` / `$env:TMP` / `%TEMP%` / `%TMP%` prefixes and allowed explicit temp-env scratch paths in `run_command` (still blocking `%TEMP%\agy_quota_guard` and non-env outside paths).
  - Fixed multiline quoted script recursion (`node -e`, `python -c`) by skipping whole-script tokens after recursive extraction (eliminating false `control_char` denials on `\n`).
  - Distinguished JS/Java/C++ `//` comments, URL schemes (`http://`, `https://`, `file://`), and PowerShell `::` static calls from real Win32 device/extended/UNC paths and NTFS ADS.
  - Allowed git revision ranges (`a..b`, `v0.1.3..v0.1.4`) and in-workspace relative `../` paths whose canonicalized target stays strictly inside authorized roots without reparse/junction escapes.
- **Zero Routine `ask_question` Prompts in Admin Mode (`quota_guard_fast.cpp`, `ace_admin.py`, `admin_mode.md`, `SKILL.md`):** Strengthened the live `PreInvocation` ownership directive and Admin Mode rules to prohibit routine `ask_question` calls and confirmation pauses for internal technical, license, library, style, or next-step decisions inside the workspace.
- **Single Unified `AntiLimity` Sidebar Panel (`ace_mcp.py`, `plugin.json`, `admin_panel.html`, `test_v014_ultracode.py`):** Removed duplicate `com.google.antigravity/ui.entrypoints` from the `ultracode` tool (keeping `resourceUri: ui://antilimity/admin-panel.html` so `/ultracode` opens the same unified panel) and unified the sole sidebar/aux-pane entrypoint, plugin `displayName`, and HTML `<title>` to **`AntiLimity`** (verified by regression assertion `len(all_global_eps) == 1`).

## [0.1.4] - 2026-12-13

**UltraCode** — Orthogonal Adaptive Intelligence & Multi-Agent Orchestration Layer built strictly on Antigravity's verified local extension surfaces (unified MCP App UI panel `55,920 B < 56 KiB` + Official Antigravity Plugin + `PreInvocation`/`PreToolUse`/`PostToolUse`/`Stop` hooks + native C++20 WAL `user_version = 12` engine `846,848 B` + Python UltraCode Engine + `PCSC v2.3` + `ultracode.bat` CLI) with **zero fake model knobs**, exact **`3,294 B <= 3,316 B`** eager MCP wire budget (`+0 B` Turn-0 bloat), exact 3 OS DLLs (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`), `0` `.pdb` leaks, **`0 B`** UltraCode-OFF / `T0` steering overhead, and absolute **`SEC-12`** Local Permissions orthogonality (`never_elevate_permissions = true`).

### Added

- **Unified Control Center UI with Signature Purple Active Overlay (`payload/ui/admin_panel.html`, `payload/plugin/*`, `payload/skills/ultracode/SKILL.md`, `ace_mcp.py`):**
  - Preserves the single self-contained offline SEP-1865 (`2026-01-26`) MCP App UI panel (`ui://antilimity/admin-panel.html`, **`55,920 B < 56 KiB`**, `0` BOM, strict LF, zero external URLs, zero `localStorage`, zero DOM XSS, `node --check` PASS) presenting both orthogonal axes: **Axis 1** (`Request Review`, `Default`, `Auto`, `Turbo`, `Admin` radio selector) separated by `<hr class="uc-divider">` from **Axis 2** (`UltraCode` independent toggle switch with prism/sparkle SVG icon and compact server-confirmed UltraCode Intelligence Telemetry strip hidden when OFF).
  - Server-confirmed `html[data-ultracode="on"]` signature UltraCode purple (`#8B5CF6` / `#A78BFA` / `#C4B5FD` dark; `#7C3AED` / `#6D28D9` / `#5B21B6` light) active overlay across **all 5** Local Permissions modes (`5/5`), `#brandIcon`, and `#modePill` (retaining each mode's exact label alongside a compact sparkle icon, persisting across mode switches `5/5`, and immediately reverting when UltraCode is toggled OFF with zero fake optimistic purple).
  - Added 4th lazy MCP tool `ultracode` (`aux_pane` + `global` entrypoints, `0` required params, `+0 B` Turn-0 eager bloat — 6 eager tools remain byte-identical at **`3,294 B <= 3,316 B`**), extended hidden `_UI_NONCE`-authenticated `admin_ui_action` with `set_ultracode`, `set_ultracode_policy`, `ultracode_mission`, and `ultracode_reset_thrash`, and updated `--admin-only` mode to `["admin", "ultracode", "admin_ui_action"]`.
  - Updated Official Antigravity Plugin (`payload/plugin/plugin.json` v0.1.4, strict `schemas/v1/plugin.json` `additionalProperties: false`, `<= 3` suggested prompts) with `/ultracode` skill (`payload/skills/ultracode/SKILL.md` + plugin mirror) and `payload/plugin/rules/ultracode_mode.md` (`trigger: model_decision`).
- **5-Layer UltraCode Intelligence & Orchestration Engine (`payload/scripts/ace_ultracode.py`, `ace_common.py`, `ace_admin.py`, `ace_pcsc.py`):**
  - **Layer 1 — Deterministic `T0/T1/T2/T3` Adaptive Complexity Classifier:** Pure 32-bit integer EN+RU scorer (`0..100` pts, `< 1 ms` C++20 p95, `100%` C++20 <-> Python parity across `44/44` vectors) with prompt-gated topology dampener (giant-monorepo typos stay strictly `T0`), `T3` parallelizability gate (single-file deep bugs clamp to `T2`), manual `pinned_tier` / `max_tier` clamps, and asymmetric hysteresis (`0`-turn promotion, `-10 pt` deadband + `dwell_turns >= 2` sticky demotion).
  - **Layer 2 — Grounded 6-Stage `context_pack` (`<= 8,400 B`, `0` spills) & Durable Mission Anchor:** Fuses Mission Anchor, Repo Topology & verify command, warm `AceGraphEngine` dossier/impact/path/field-access, deduplicated structural `AceFtsEngine` hits, SHA-256 fresh invariants/decisions/checkpoints/hypotheses/workstream locks, and actionable `next_reads` within a hard `8,400 B` cap (verified on a real 632-file Vulkan/Mixin Java+GLSL codebase at **`6,671 B`** vs. `191,107 B` raw = **`28.65x` compression / `-96.51%` bytes** in **`54.04 ms`** warm p50, and `8.10x` / `-87.65%` vs. top-10 FTS files `54,026 B`). Persists `msn_*` goals, acceptance criteria, non-negotiables, risks, and revisions across `%TEMP%` wipes (`25.88 ms` rehydration) and **`PCSC v2.3`** (`## UltraCode Mission State` `247 B <= 450 B`, `0 B` when OFF, total inline `<= 8,400 B`).
  - **Layer 3 — Conflict-Free Workstream Planner, Runtime Locks & CoW Wave Merge:** 4-stage `plan_workstreams` validator (fail-closed path safety, Kahn's `O(V + E)` DAG wave sort rejecting `CONFLICT_CYCLE`/`CONFLICT_UNKNOWN_DEP`, dual extensional + symbolic glob overlap rejection `CONFLICT_OVERLAP`, warm graph `CONTRACT_COUPLING_WARNING`, Zero-Downgrade `model_tier` assignment, `<= 1,600 B` role-scoped briefs), `claim_workstream`/`release_workstream`, dynamic `replan_workstream`, and `merge_wave` Gate 1.5 + `ace_branch` 3-way CoW integration.
  - **Layer 4 — Hypothesis Ledger, Zero-Spawn `PostToolUse` Anti-Thrash & Unified `Stop` Blind-Spot Audit:** `record_hypothesis`/`update_hypothesis`/`record_review` (auto-cross-checking warm callers & unchecked acceptance criteria); zero-spawn C++20 `bcrypt.dll` + Python SHA-256 `A -> B -> A` edit oscillation, `>= 4` hot-file churn, and repeat-error detection triggering delta-deduped `[ULTRACODE PIVOT]` (`379 B <= 420 B`, repeat dedup `0 B`); unified `Stop` Blind-Spot Audit (`T2`/`T3` root-only, standalone cap `<= 1`, combined `Admin + UltraCode` cap `<= 2`, prose-only `[ULTRACODE_BLOCKED:]` -> `('BLOCKED', 0)` ignoring fenced code blocks, `0` subagent/swarm trapping, `0` DB writes when OFF).
- **Native C++20 WAL `user_version = 12`, Fused `PreInvocation` & 17-Check Doctor (`quota_guard_fast.cpp`, `quota_guard.py`, `agy_quota_audit.py`, `quota_guard_config.json`):**
  - SQLite `user_version = 12` schema adding 6 `ultracode_*` tables (`ultracode_state` with `CHECK (never_elevate_permissions = 1)`, `ultracode_sessions`, `ultracode_missions`, `ultracode_workstreams`, `ultracode_hypotheses`, `ultracode_reviews`) + 7 indexes with concurrent zero-drop `v8/v9/v10/v11 -> v12` migration (`264.6–385.4 ms`, `integrity_check = ok`), corrupt-triplet self-heal, and automatic `%TEMP%`-wipe rehydration from durable `ace_state.db`.
  - Single fused `PreInvocation` header (`0 B` OFF/T0/unchanged, `286–312 B <= 550 B` UltraCode-only, `429 B <= 720 B` fused `Admin + UltraCode` — never two stacked system messages).
  - Upgraded `agy_quota_audit.py` / `installer/doctor.bat` with Check `#12 ultracode_health` (`12` standard / `17` `--doctor --deep` checks) and `--ultracode on|off|status [--json]`.
- **CLI, Installer, Packaging, Hygiene, 7-Gate Suite & Stage 4 Empirical Proof (`installer/ultracode.bat`, `installer/install.ps1`, `installer/uninstall.ps1`, `scripts/*`, `tests/test_v014_ultracode.py`):**
  - Added `installer/ultracode.bat` (and release ZIP root `ultracode.bat`, 0-BOM + CRLF, Unicode/Cyrillic/spaces/parens path safe) supporting `status`, `on`, `off`, `tier`, `mission`, `plan`, `pack`, and `audit`.
  - Upgraded `install.ps1` (`-UltraCode` switch orthogonal to `-AutonomyMode`, `"ultracode"` config deep-merge enforcing `never_elevate_permissions = true`, `skills/ultracode/SKILL.md`, `ultracode` lazy MCP config, `mcp_ace_ultracode|mcp_ace_ultracode_ui_action` `PreToolUse` matcher, isolated self-test) and `uninstall.ps1` clean teardown.
  - Added 7-gate `tests/test_v014_ultracode.py` (`U1–U7`) and Scenario 10 (`v0.1.3 -> v0.1.4` + `-UltraCode` + `ultracode.bat` + clean uninstall) in `tests/test_installer_e2e.py`.
  - **Empirical Stage 4 Verification (`v0.1.3` vs `v0.1.4` & 6-Arm Full-Model Paired A/B):** Layer 1 zero-regression (`+0 B` eager schema `3,294 B`, `632`-file warm `manifest` `0.213 ms` / `grep` `120.88 ms`, `context_pack` `6,671 B` = `28.65x` / `-96.51%` in `54.04 ms`); Layer 2 `8/8` (`S1–S8`) PASS; Layer 3 `41/41` hidden adversarial holdouts PASS across all 6 arms, `T0` `0 B` steering & `-5.6%` `W1`, **`+26.4%` double-blind core quality (`53/80 -> 67/80`: Scenario B `T2 tx_cache_engine` `25 -> 35/40`, Scenario C `T3 Admin dag_scheduler` `28 -> 32/40`; Criterion 5 `UNSCORED` on metadata-only test export)**, `+20.3%` read / `+26.5%` snapshot concurrency (`B1`), and `9/9` exact SHA-256 Admin rollback (`C0` & `C1`).

### Fixed

- **WAL Truncation TOCTOU Hardening (`quota_guard_fast.cpp:IsWalHeaderClearlyCorrupt`, `quota_guard.py:_is_wal_header_corrupt`):** Replaced stale `stat`-then-read checks with a read-32B-first probe (missing / `nr == 0` / `sz == 0` / valid SQLite WAL magic `0x377f0682`/`0x377f0683` return healthy immediately with `0` sleeps) plus a bounded `10 ms` 2nd confirmation probe only when the first probe observes a suspicious `< 32 B` or invalid header (`30/30` 16-way mixed C++20+Python `v8 -> v12` stress = `480` concurrent procs, `0` lost rows, `0` false quarantines; genuine corrupt WALs still quarantined).
- **Full-File C++20 `std::string_view` Lifetime Audit (`quota_guard_fast.cpp`):** Replaced dangling `std::string_view` temporaries bound to by-value `std::string` helpers (`NormalizeRelPosixLower` and `SEC-12B` `trim_ascii_lower`) with owned `std::string` values and verified `0` remaining dangling `std::string_view` bindings across the entire native file (`280/280` C++20 `SEC-12` stress denies, `0` fail-open bypasses).
- **Win32 Extended Path Prefix Normalization & UTF-8 `?` Glob Parity (`quota_guard_fast.cpp`, `quota_guard.py`, `ace_ultracode.py`):** Added iterative `StripWin32ExtendedPathPrefixUtf8` / `_strip_win_ext_prefix` (`\\?\`, `\\.\`, `//?/`, `//./`, `\\?\UNC\`, `9/9` C++20 <-> Python parity) and UTF-8 codepoint-aware `advance_utf8_cp` in `GlobMatchSegmentCI` for `?` and `*` (`5/5` parity across ASCII, Cyrillic, and 4-byte emoji codepoints).
- **Admin+UltraCode `[ULTRACODE_BLOCKED:]` Prose-Only Parity & Test Harness Pipe Cleanup:** Unified `ace_admin.evaluate_unified_stop` and C++20 `Stop` to persist `('BLOCKED', auto_nudge_count=0)` strictly on prose `[ULTRACODE_BLOCKED:]` tokens while ignoring fenced backtick/tilde code-block examples (`6/6` parity); closed `stdin`/`stdout`/`stderr` cleanly in `_McpStdioClient.close()` (`tests/test_v014_ultracode.py`) for `0` `ResourceWarning`s under `-W error`.

### Security

- **`SEC-12A..12C` Absolute Local Permissions Orthogonality & Runtime Workstream Write-Lock Guard (`100%` C++20 <-> Python Parity):**
  - **`SEC-12A` (Zero Permission Elevation):** `never_elevate_permissions = true` is hardcoded and immutable across C++20, Python, and SQLite (`CHECK (never_elevate_permissions = 1)`). `auto_approve` is emitted strictly and exclusively when `autonomy.mode == "admin"`; UltraCode never modifies `Request Review / Default / Auto / Turbo / Admin` permission rules or relaxes `SEC-11A..11E` (`100/100` `5x2` orthogonality matrix checks, `0` bypasses).
  - **`SEC-12B` (Anti-Self-Toggle & Cross-Axis Mutation Guard):** Routes `mcp_ace_ultracode` and `mcp_ace_ultracode_ui_action` through `PreToolUse`; unconditionally denies `ultracode_ui_action` / `admin_ui_action`, case/whitespace-padded cross-axis policy containers (`POLICY`, `' policy_updates '`, nested `autonomy`), and any non-boolean `never_elevate_permissions` (`7/7` 3-way parity across `ace_ultracode.py`, `quota_guard.py`, and `quota_guard_fast.exe`); forces `force_ask` on model-initiated UltraCode toggle/policy changes while allowing authenticated user clicks in `ui://antilimity/admin-panel.html` (`_UI_NONCE`).
  - **`SEC-12C` (Active Workstream File-Ownership Lock Enforcement):** When UltraCode and `workstream_lock_enforcement` are enabled, mutating tools (`edit_file`, `write_file`, `mcp_ace_exec(patch_verify)`, `mcp_ace_vm(patch)`) targeting a file matched by another worker's `running` `read_write` workstream glob (including Win32 extended path prefixes and UTF-8 `?` globs) are deterministically denied in both C++20 and Python (`280/280` C++20 `SEC-12` stress denies, `0` SQLite queries when UltraCode is OFF).

## [0.1.3] - 2026-12-13

**Admin Mode** — Autonomous Workspace Governance Overlay built exclusively on Antigravity's five official extension surfaces (MCP App UI panel + Official Antigravity Plugin + `Stop`/`PreToolUse`/`PostToolUse`/`PreInvocation` hooks + native C++20 WAL v11 engine + Python Workspace Ownership Engine + CLI/installer) with zero IDE binary patching, exact `3,294 B <= 3,316 B` eager MCP wire budget (`0 B` Turn-0 bloat), exact 3 OS DLLs (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`), `0` `.pdb` leaks, and `0` non-admin DB writes (`9.0 ms` p50 `Stop`).

### Added

- **Interactive MCP App UI Panel & Official Antigravity Plugin (`payload/ui/admin_panel.html`, `payload/plugin/*`, `payload/skills/admin/SKILL.md`, `ace_mcp.py`):**
  - Self-contained offline SEP-1865 (`2026-01-26`) MCP App UI panel served at `ui://antilimity/admin-panel.html` (`45,733 B`, `mimeType: "text/html;profile=mcp-app"`, per-process 128-bit `_UI_NONCE` auth, zero DOM XSS, zero external URLs, zero Node/npm runtime, zero `localStorage`, default-deny CSP compliant, native Antigravity dark/light host CSS variables) presenting the 5-tier Local Permissions & Autonomy selector (`Request Review`, `Default`, `Auto`, `Turbo`, `Admin`), Authorized Workspace Scope Lock, live lifecycle telemetry, 1-click Checkpoints & Rollback, and Decision Ledger.
  - Added MCP `resources` capability (`resources/list`, `resources/templates/list`, `resources/read`), `--admin-only` server mode (`0` eager tools), lazy `admin` tool (`aux_pane` + `global` entrypoints, `0` required params), and hidden app-only `admin_ui_action` bridge (`_meta.ui.visibility: ["app"]`) while keeping the 6 eager tools byte-identical at **`3,294 B <= 3,316 B`** (`0 B` bloat).
  - Official Antigravity Plugin bundle (`payload/plugin/plugin.json` strictly conforming to `https://antigravity.google/schemas/v1/plugin.json` with `additionalProperties: false`, `assets/logo.svg`, `/admin` skill, `model_decision` governance rule, standalone shim) deployed by `install.ps1` with zero-duplication guarantees (omitting plugin `mcp_config.json` and `hooks.json` when global `ace` + `hooks.json` are active).
- **Autonomous Workspace Ownership Engine & Two-Tier Checkpoints (`payload/scripts/ace_admin.py`, `ace_common.py`, `ace_vm.py`, `ace_branch.py`, `ace_pcsc.py`):**
  - Dual-store atomic persistence (`quota_guard_config.json` + durable `ace_state.db` + hot `state.db`) with monotonic `contract_epoch` propagation and automatic `%TEMP%`-wipe session rehydration (`27.5 ms` verified).
  - Two-tier checkpoints: Tier A SHA-256 content-addressed snapshots (`46.3 ms` p50 on 12-file repo, Git and non-Git repos, mandatory `"pre_rollback"` safety snapshot, byte-exact atomic restore in `129.7 ms` p50, live cache/watcher & `file_mutations` invalidation) and Tier B `ace_branch` CoW branches, with pre-destructive auto-checkpoint integration in `ace_vm.py:AtomicPatchAndVerify.apply()` and `ace_branch.py:merge_branch()`.
  - Pure-filesystem + World Model 2.0 10-ecosystem `detect_verify_toolchain()` (`3.7 ms` avg / `4.0 ms` p50 across 300 calls, `10/10` ecosystems), bounded self-recovery (`>= 2` consecutive failures -> mandatory `[RECOVERY PIVOT REQUIRED]` + rollback guidance; exceeding `max_auto_recovery_attempts` -> clean `BLOCKED` escalation), auditable `admin_decisions` ledger, and `<= 450 B` PCSC v2.2 `## Admin Mode State` continuity anchor (`1,095 B <= 8,400 B`, `0` spills).
- **Native C++20 WAL v11, Official `Stop` Hook & 15 Native `PreToolUse` Matchers (`quota_guard_fast.cpp`, `quota_guard.py`, `quota_guard_runner.py`, `quota_guard_config.json`):**
  - SQLite `user_version = 11` schema adding 5 `admin_*` tables (`admin_mode_state` with `CHECK (forbid_os_elevation = 1)`, `admin_sessions`, `admin_decisions`, `admin_checkpoints`, `admin_recovery_log`) with concurrent zero-loss `v8/v9/v10 -> v11` migration and `0` changes to `conv_state`.
  - Official `Stop` hook subcommand (`quota_guard_fast.exe stop`, `9.0 ms` p50 non-admin `{}` with `0` SQLite DB writes) enforcing bounded anti-premature-stop EN+RU confirmation-pause detection and unverified-edit Verify Gate (`max_auto_nudges_per_turn = 2`) with strict non-interference on `USER_CANCELED`, `MAX_*`, `[ADMIN_BLOCKED:]`, `COMPLETE`, `BLOCKED`, subagents, and swarm workers (`conversationId != rootConversationId`).
  - Delta-only hash-gated `PreInvocation` Admin context injection (`28.1 ms` p50 / `460 B <= 600 B` init, `13.5 ms` p50 / `0 B` steady unchanged) and zero-extra-spawn `PostToolUse` `needs_verify` + error-streak piggyback.
- **CLI, Installer, Hygiene & 7-Gate Admin Mode Verification Suite (`installer/admin.bat`, `installer/install.ps1`, `installer/uninstall.ps1`, `installer/doctor.bat`, `agy_quota_audit.py`, `scripts/*`, `tests/test_v013_admin_mode.py`):**
  - New `installer/admin.bat` (and release ZIP root `admin.bat`) plus `agy_quota_audit.py` / `doctor.bat` `--mode`, `--admin-status`, `--admin-audit`, `--admin-rollback`, and WAL v11 + Admin Mode `--doctor --deep` checks.
  - Upgraded `install.ps1` (`-AutonomyMode`, `-AdminRoot`, `Stop` hook + `mcp_ace_admin` matcher, UI panel + `/admin` skill + zero-duplication plugin deployment, isolated MCP App resource self-test) and `uninstall.ps1` clean teardown.
  - Extended `check_repo_hygiene.py` to audit `.html`/`.css`/`.js` (0-BOM, strict LF, leaks, legacy labels), `plugin.json` schema strictness, and required v0.1.3 ZIP deliverables; added 9-scenario `test_installer_e2e.py` and 7-gate `tests/test_v013_admin_mode.py` (`A1–A7`).
  - Empirically verified across Layer 1 (`v0.1.2 -> v0.1.3` zero regression), Layer 2 (`6/6` autonomy safeguards & `10/10` boundary blocks vs. `0/6` & `1/10` in `Turbo`), and Layer 3 live paired full-model `ledger_engine` A/B (`18/18` tests, `-2.92%` W1, `-0.65%` W2, `-7.56%` output, `-5.71%` wall, `1` SHA-256 checkpoint + `2` SQLite decisions + verified round-trip rollback).

### Security

- **SEC-11A..11E Fail-Closed Workspace Ownership Boundary (`97/97` `100%` C++20 <-> Python Parity; `182` Core+Admin / `287` Total Security Checks, `0` Bypasses):**
  - **SEC-11A (Immutable OS Elevation Block):** Hardcoded non-overridable `forbid_os_elevation = true` across C++20, Python, and SQLite `CHECK` constraint; denies `runas`, `sudo`, `gsudo`, `doas`, `pkexec`, `-Verb RunAs`, `ShellExecute.*runas`, `schtasks /rl highest`, `net localgroup administrators`, `takeown`, `bcdedit`, `reg add/delete HKLM`, `Set-ExecutionPolicy LocalMachine`, UAC auto-elevate binaries, and COM elevation monikers even if `quota_guard_config.json` is tampered to `false`.
  - **SEC-11B (Fail-Closed Workspace Containment):** Denies empty `authorized_roots`, writes/deletes outside locked roots, `..`/tilde/UNC/`\\?\`/ADS/reserved Win32 names, and NTFS junctions/reparse points; fails closed to `force_ask` on obfuscated PowerShell (`-EncodedCommand`/`iex`); emits `auto_approve` strictly for verified in-workspace operations (always honoring host `Deny`/`Ask` rules).
  - **SEC-11C (Immutable Protected Host Paths & Host Tampering):** Denies edits/shell tampering targeting `~/.gemini/config/*`, `%WINDIR%`, `Program Files*`, `ProgramData`, `~/.ssh`/`~/.aws`/`~/.gnupg`/`~/.kube`, `~/.gitconfig`, Startup folder, `hosts`, `netsh`, DNS/service/proxy settings, and custom `protected_paths`.
  - **SEC-11D (Git Push Consent & Pre-Destructive Checkpoint Gate):** Forces `force_ask` on any `git push` (incl. `--force`/`-f`/`--force-with-lease`/`--mirror`/`--delete`); blocks `git reset --hard` and `git clean -fd*` without a fresh checkpoint (`age <= 120s`).
  - **SEC-11E (Anti-Self-Elevation Gate):** Routes `mcp_ace_admin` through `PreToolUse` and forces `force_ask` on model-initiated `set_mode("admin")` or `set_scope`, while allowing direct user clicks in the MCP App panel via hidden app-only `admin_ui_action`.

## [0.1.2] - 2026-12-13

Extreme-scale performance, zero-drift World Model 2.0, zero-spawn multi-format Tier-0 native C++20 diagnostics, pure-Python 3-way CoW merge, and hardened transactional operations release preserving `100%` full flagship model intelligence (`3,294 B <= 3,316 B` eager MCP wire schema, `-22 B` net, `MAX_MCP_UTF8_BYTES = 9,600`, zero IDE binary patching, zero network calls).

### Added

- **Win32 `ReadDirectoryChangesW` Watcher & `< 5 ms` Monorepo Warm SLA (`ace_common.py`, `ace_graph.py`, `ace_fts.py`, `ace_contracts.py`):**
  - Pure-stdlib ctypes `Win32RepoWatcher` / `RepoWatchManager` / `WatchDelta` with overlapped I/O, zero-startup-race readiness barrier, canonical `.git` ref/HEAD tracking, `should_skip_dir` filtering, overflow/dir-rename fallback, strict ephemeral-path exclusion, and guaranteed `CancelIoEx` + `GetOverlappedResult` + `CloseHandle` teardown (`0 WinError 32`).
  - Watch-driven `get_fast_repo_fingerprint()` (`0` `os.scandir` on clean watch) and `O(k)` dirty-path incremental delta sync in `AceGraphEngine` and `AceFtsEngine` for 5,000+ file polyglot monorepos.
- **Native C++20 WAL v10, `O(delta)` Transcript Cursor, 4-Format Zero-Spawn Tier-0 Validators & Semantic Anti-Thrash (`quota_guard_fast.cpp`, `quota_guard.py`, `quota_guard_config.json`):**
  - SQLite `user_version = 10` schema (concurrent zero-loss `v8/v9 -> v10` migration, 15 `conv_state` cursor/velocity columns, `semantic_events`, `tool_waste_stats`, covering indexes `idx_ped_ns` and `idx_fm_ns`, 1-in-16 PID checkpoint leader election, zero-write clean Tier-0 skip).
  - Three-tier `O(delta)` transcript reader (Tier-0 `0 B` unchanged steady turn via `GetFileAttributesExW`, Tier-1 `SetFilePointerEx` delta fold, Tier-2 auto tail re-anchor).
  - Pure stdlib C++20 Tier-0 syntax validators (`<= 512 KiB`, `0` Python spawns, strictly 3 OS DLLs) across **`.json`**, **`.toml`**, **`.xml`/`.svg`**, and **`.yaml`/`.yml`**.
  - Non-blocking semantic anti-thrash advisories (`read_file` A<->B ping-pong, `edit_file` flip-flop, failing `run_command` streak), calibrated `est_turns_to_200k` projection, `tool_waste_stats` attribution, and 8 newly-native C++20 routing ports (incl. native PowerShell 5.1 `&&` rewriter, `Start-Sleep` guard, `define_subagent`, `mcp_ace_memory`, and `self_check --fast`).
- **Graph 2.5, Structural FTS5 2.5 & Multi-Ecosystem External-Type Oracle 2.0 (`ace_graph.py`, `ace_fts.py`, `ace_ext_oracle.py`, `ace_mcp.py`):**
  - Bidirectional shortest call-path (`graph(action="path", target="Src->Dst")`, `bundle op="path"`), selective AST `READS_FIELD` edges & `query_field_access()`, and multi-hop `dossier(depth=1..3)`.
  - FTS5 structural query filters (`def:`, `call:`, `code:`, `comment:`, `path:`, `ext:`), top-level regex `|` alternation FTS5 `OR` pushdown, and BM25 + code-tier hybrid ranking.
  - Polyglot External-Type Oracle 2.0 covering JVM `.class`/`.jar`/`.jmod` (annotations, `Record`, `InnerClasses`, ForgeGradle/NeoGradle caches), Python `.whl`/`.pyi`/`.py` (`ast.parse` only, `0` imports), and TypeScript `.d.ts` (`node_modules/@types`), hardened against zip-bombs, archive path traversal, and malformed bytecode.
- **AST-Boundary-Snapped Truncation, De-Hardcoded Manifest 2.5 & Verifier 2.5 (`ace_contracts.py`, `ace_outliner.py`, `ace_verify.py`):**
  - Shared `snap_lines_to_ast_boundary()` eliminating mid-method cuts and emitting compact `[remaining symbols: ...]` trailers + `<= 220 B` capped batch breadcrumb headers.
  - Generic AST `IMixinConfigPlugin` property-prefix extractor, per-mixin exact annotation counts (`@Shadow`, `@Overwrite`, `@Inject`, `@Redirect`, distinct from Java `@Override`), `tools/` validator discovery, generic shader include DAG, and polyglot workspace edges.
  - Verifier 2.5 adding backtick path + `{a,b,c}` brace-glob expansion checks, prose comment-only symbol detection, inverted `@Shadow` & Mixin hook count verification, and `@Override`-vs-`@Overwrite` mismatch diagnosis.
- **Pure-Python 3-Way CoW Merge, Gate 1.5 AST Validation, 4-Worker Warm VM Pool & PCSC v2.2 SHA-256 (`ace_branch.py`, `ace_vm.py`, `ace_pcsc.py`):**
  - Zero-subprocess pure-Python 3-way line-level CoW merge (`_py_merge_3way_lines`, structured conflict hunks, optional conflict markers) + Gate 1.5 pre-merge AST syntax check before mutating primary disk.
  - Bounded 4-worker parallel warm VM pool (`BoundedSemaphore(4)`, 192 MiB RSS worker recycle) with `G.path()`, `G.field_access()`, `G.callees(depth=1..4)`, `G.mixin_map()`, `S.ast_slice()`, and `S.diff()`.
  - PCSC v2.2 per-symbol `body_sha256` continuity capsules (`<= 8,400 B` inline, `0` spills, v2.0/v2.1 backward compatible) and Repo World Model 2.0 (`query_world_model` relevance ranking + per-symbol SHA-256 invariant freshness).
- **15-Point `--doctor --deep`, `--gc-cache`, WAL v10 `--tools`/`--compare` & 10-Gate Endurance Suite (`agy_quota_audit.py`, `tests/test_v012_endurance_and_gates.py`):**
  - Deep diagnostics (`win32_watcher_health`, `sqlite_wal_deep_integrity`, `cache_disk_breakdown`, `hook_latency_deep_bench`, `vendor_manifest_sha256`), cache garbage collector (`--gc-cache`), and `E1–E10` extreme endurance suite (5,000-file monorepo, 32-way/500-op WAL v10 contention, 100-call stdio MCP leak audit, 85+ `SEC-1..SEC-10` vectors).

### Fixed

- **Concurrency & Handle Safety (`B1–B12`):** Ref-counted `HotRepoCacheRegistry.checkout()` with deferred cross-thread close + per-connection `RLock` in `ContractCache`, `BufferedAceStatePool`, `AceGraphEngine`, and `AceFtsEngine` (eliminating cross-thread `sqlite3_close()` crashes and dead-thread RO conn leaks); canonical git-root `_repo_key()`; typed non-colliding slot constants (`SLOT_MANIFEST_DATA`/`SLOT_MANIFEST_MD`); single canonical 12-char `git_head` + `should_skip_dir` World Model snapshot eliminating false `[WORLD_DRIFT]`; fixed UTF-8 byte-length accounting in `ace_fts.py`, `ace_verify.py` self-repo prefix skip (`B10`), and lazy `branch.dry_run` schema (`B12`).
- **Installer & Packaging Reliability (`INS-1..INS-5`, `PKG-1..PKG-2`):** Transactional mid-install / self-test automatic rollback in `installer/install.ps1`; persistent `_antilimity_preinstall_backup.txt` preserved across multi-hop upgrades (`v0.1.0 -> v0.1.1 -> v0.1.2`) plus `uninstall.ps1 -RollbackLastUpgrade`; `ReadOnly` attribute clearing & atomic file swaps; hash-tracked `.antilimity_profile_files.json` cleanup when switching `engineer -> clean` while preserving user edits; exact `CommandLineToArgvW` quoting + `ANTILIMITY_BUILD_OUT` special-char safety + UTF-8 `doctor.bat` (`--doctor --deep` & `--gc-cache` forwarding); preserved sibling top-level keys in `uninstall.ps1` `mcp_config.json`; dynamic prior-patch version audit in `scripts/check_repo_hygiene.py`; strict `self_check` version + 3-DLL PE32+ verification in `scripts/build_release.py`.

### Security

- **SEC-6..SEC-10:** Shared fail-closed `ace_common` path validators rejecting tilde prefixes (`~`, `~/`, `~\`, `~user/`), Win32 device/extended prefixes (`\\?\`, `\\.\`), NTFS ADS, and reserved Win32 names uniformly across `cow`, `git_worktree`, `patch_verify`, `ace_vm`, and C++20 `quota_guard_fast.cpp`; expanded jailed shell escape blocks (`${env:...}`, bare `~`, `git -c`, `subst`, `reg`, `schtasks`, `netsh`, `sc.exe`, `tar -C`, PowerShell dot-sourcing, inline `python -c`/`node -e`); `patch_verify` build-manifest edit smuggling protection inside branch jails; leading-`-` path hardening and `QUOTA_GUARD_STATE_DB`-anchored `SHEETS_DIR` in `quota_media_sheets.py`; strictly preserved 3-DLL PE32+ import surface (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`, `0` `.pdb` paths).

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

[0.1.4]: https://github.com/Fitals/AntiLimity/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Fitals/AntiLimity/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Fitals/AntiLimity/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Fitals/AntiLimity/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Fitals/AntiLimity/releases/tag/v0.1.0
