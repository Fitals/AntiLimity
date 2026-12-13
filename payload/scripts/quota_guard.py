#!/usr/bin/env python3
"""
AntiLimity v0.1.4 (QuotaGuard + Admin Mode + UltraCode) — Full-Power Zero-Waste Lifecycle Hook Engine

Uses 100% official public Antigravity hooks (`PreInvocation`, `PreToolUse`,
`PostInvocation`, `PostToolUse`, `Stop`), a Native C++20 x64 fast-path dispatcher
(`quota_guard_fast.exe` via Windows built-in `winsqlite3.dll`), and
self-healing SQLite WAL v12 state (`%TEMP%\\agy_quota_guard\\state.db`) to
maximize weekly quota longevity at 100% FULL MODEL INTELLIGENCE while supporting
optional Admin Mode autonomous workspace governance (`SEC-11A..11E`, delta-only
Admin `PreInvocation` context, and bounded `Stop` anti-stall verification gate)
and orthogonal UltraCode adaptive intelligence & orchestration (`SEC-12A..12C`,
pure-integer `T0-T3` complexity routing, zero-spawn SHA-256 `A->B->A` thrash
pivot, fused `Admin+UltraCode` `PreInvocation`, and unified `Stop` Blind-Spot Audit):

  1. PostInvocation Zero-Waste Auto-Park (`terminationBehavior: "terminate"`):
     - Child final `send_message` auto-park (skips unread closing-echo turn).
     - Async background `run_command` auto-park (verified against live DB steps).
  2. Hybrid Native C++20 Fast-Path (`quota_guard_fast.exe`) + `python -S -B`:
     - Native fast-pass across 15 high-frequency tools including `mcp_ace_memory`,
       `define_subagent`, native PowerShell 5.1 `&&` rewriter, native `Start-Sleep`
       deny, bounded `Get-Content`, `O(delta)` transcript cursor, semantic anti-thrash,
       and zero-spawn inline `.json`/`.toml`/`.xml`/`.svg`/`.yaml` syntax validators.
  3. Crash-Proof `ffmpeg` HD Contact-Sheet Engine (`quota_media_sheets.py`):
     - Auto-generates cached timestamped HD JPEG contact sheets for large raw
       videos (>8 MB) and same-folder image bursts (>=6 images).
  4. Zero-Downgrade Subagent/Swarm Routing & Post-Compaction Reset:
     - Preserves high-judgment roles and active writers on full model; routes
       strictly mechanical read-only tasks to `flash`.
  5. Adaptive Predictive Pre-Cliff Telemetry, Hardened Branch Path-Jail & Async Diags:
     - Calibrated EWMA pre-cliff telemetry with velocity-aware `est_turns_to_200k`,
       live `tool_waste_stats`, hardened `SEC-6..10` branch path-jail & `patch_verify`
       build-manifest guards, and offline 14-language Tree-sitter post-edit diagnostics.

Strictly fail-open, pure binary UTF-8 stdin & ASCII JSON stdout, zero secret access.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import sqlite3
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

_SCRIPTS_DIR = Path(__file__).resolve().parent
_GEMINI_HOME = Path(os.environ.get("GEMINI_HOME") or (Path.home() / ".gemini"))
CONFIG_DIR = _SCRIPTS_DIR.parent
_ENV_CONFIG = os.environ.get("QUOTA_GUARD_CONFIG", "").strip() or os.environ.get("ACE_ADMIN_CONFIG_PATH", "").strip()
CONFIG_PATH = Path(_ENV_CONFIG) if _ENV_CONFIG else (CONFIG_DIR / "quota_guard_config.json")
_ENV_EVENTS = os.environ.get("QUOTA_GUARD_EVENTS_LOG", "").strip()
EVENTS_LOG = Path(_ENV_EVENTS) if _ENV_EVENTS else (_SCRIPTS_DIR / "quota_guard_events.jsonl")
_ENV_STATE_DB = os.environ.get("QUOTA_GUARD_STATE_DB", "").strip()
if _ENV_STATE_DB:
    STATE_DB = Path(_ENV_STATE_DB)
    STATE_DIR = STATE_DB.parent
else:
    STATE_DIR = Path(tempfile.gettempdir()) / "agy_quota_guard"
    STATE_DB = STATE_DIR / "state.db"
SHEETS_DIR_NORM = os.path.normcase(os.path.abspath(str(STATE_DIR / "sheets")))

BRAIN_DIRS = [
    _GEMINI_HOME / "antigravity" / "brain",
    _GEMINI_HOME / "antigravity-ide" / "brain",
    _GEMINI_HOME / "antigravity-cli" / "brain",
]

CONV_DIRS = [
    _GEMINI_HOME / "antigravity" / "conversations",
    _GEMINI_HOME / "antigravity-ide" / "conversations",
    _GEMINI_HOME / "antigravity-cli" / "conversations",
]

SUMMARY_DBS = [
    _GEMINI_HOME / "antigravity" / "conversation_summaries.db",
    _GEMINI_HOME / "antigravity-ide" / "conversation_summaries.db",
    _GEMINI_HOME / "antigravity-cli" / "conversation_summaries.db",
]

IMAGE_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff",
}

VIDEO_EXTS = {
    ".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v",
}

AUDIO_EXTS = {
    ".wav", ".mp3", ".ogg",
}

MEDIA_EXTS = IMAGE_EXTS | VIDEO_EXTS | AUDIO_EXTS

LOOP_EXEMPT_TOOLS = {
    "update_focus",
    "update_steps",
    "send_message",
    "post_message",
    "schedule",
    "ask_question",
    "define_subagent",
    "manage_task",
    "manage_subagents",
}

# Exploratory tools paused on >=440k runaway brake.
# Delivery & edit tools ('finish', 'send_message', 'post_message', 'edit_file', 'write_file', 'mcp_ace_memory')
# are ALWAYS allowed so child subagents and workflow children can cleanly finish!
SUBAGENT_BRAKE_BLOCKED_TOOLS = {
    "read_file",
    "run_command",
    "search_web",
    "invoke_subagent",
    "run_workflow",
    "mcp_ace_read",
    "mcp_ace_grep",
    "mcp_ace_exec",
    "mcp_ace_media",
    "mcp_ace_graph",
    "mcp_ace_vm",
}

BRANCH_JAIL_TAG_RE = re.compile(r"\[ACE_BRANCH_JAIL:([A-Za-z0-9_.-]{1,64})\]")
JAIL_HARMLESS_REDIR_RE = re.compile(
    r"(?i)(?:[12]?>&\s*[12]|[12]?>+\s*(?:\$null|nul|/dev/null)(?=$|[\s;&|)]))+"
)
JAIL_CMD_MUTATE_RE = re.compile(
    r"(?i)(?:"
    r"(?:^|[^&])>{1,2}\s*\S|"
    r"\b(?:set-content|add-content|out-file|new-item|remove-item|move-item|"
    r"copy-item|rename-item|clear-content|tee-object|xcopy|robocopy|rmdir|erase|mklink|icacls|attrib|"
    r"start-process|saps|invoke-expression|iex|invoke-command|icm|new-object|invoke-webrequest|iwr|"
    r"powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)(?:\.exe)?\b|"
    r"(?:^|[;&|(\r\n]\s*)(?:&\s*)?['\"]?(?:[a-z]:[\\/][^\s'\"`;&|()<>]*[\\/]|(?:\.[\\/]))?"
    r"(?:rm|del|rd|mv|move|ren|rename|cp|copy|mkdir|md|tee|patch|sc|ac|ni|ri|mi|cpi|"
    r"gcc|g\+\+|clang|clang\+\+|cl|link|ld|rustc|javac)(?:\.exe)?['\"]?(?=$|[\s;&|)])|"
    r"(?:^|[\s'\"])(?:--basetemp\b|-o(?=\S|\s)|/f[oe](?=\S)|@[a-z]:[\\/])|"
    r"\bsed\s+-i\b|"
    r"\bgit\b[^;&|\r\n]*\b(?:commit|checkout|switch|apply|am|merge|rebase|reset|clean|stash|add|rm|mv|restore|cherry-pick|push|pull|tag\s+-d|branch\s+-[dDmM])\b|"
    r"\[?(?:system\.)?(?:io\.file|io\.directory|io\.fileinfo|diagnostics\.process)\]?\s*::|\b(?:filestream|streamwriter)\b|"
    r"\b(?:os\.open|open)\s*\(|\b(?:write_text|write_bytes)\s*\(|"
    r"\bshutil\.(?:copy\w*|move|rmtree)\s*\(|\bos\.(?:remove|unlink|rename|replace|symlink|link|makedirs|mkdir|chmod)\s*\("
    r")"
)
JAIL_SCRIPT_EXEC_RE = re.compile(
    r"(?i)(?:^|[;&|(\r\n]\s*)(?:&\s*)?['\"]?(?:[a-z]:[\\/][^\s'\"`;&|()<>]*[\\/]|(?:\.[\\/]))?"
    r"(?:pythonw?(?:3|\d+(?:\.\d+)?)?|pyw?|pytest|powershell|pwsh|cmd|node|deno|bun|bash|sh|perl|ruby|"
    r"wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)"
    r"(?:\.exe)?['\"]?(?=$|[\s;&|)])"
)
JAIL_LINK_RE = re.compile(
    r"(?i)(?:\bmklink\b|-itemtype\s+['\"]?(?:junction|symboliclink|hardlink)\b|\bos\.(?:symlink|link)\s*\()"
)
JAIL_DOTDOT_RE = re.compile(r"(?<!\.)\.\.(?:[\\/]|$|[\s'\"();&|><,=])")
JAIL_ENCODED_EVASION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)(?:\.exe)?\b|"
    r"(?:^|[\s'\"])[-/](?:ec|en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)\b|"
    r"(?:^|[\s'\"])/e\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?(?:^|[\s'\"])[-/]e\b|"
    r"%~|![a-z_][a-z0-9_]*!"
    r")"
)
JAIL_DIAGNOSE_LAUNCHER_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|"
    r"start-process|saps|invoke-expression|iex|invoke-command|icm|"
    r"new-object|invoke-webrequest|iwr|pythonw(?:3|\d+(?:\.\d+)?)?|pyw|bash|sh)(?:\.exe)?\b|"
    r"(?:^|[\s'\"])[-/](?:ec|en\w*|enc\w*)\b|"
    r"(?:^|[\s'\"])/e\b|"
    r"(?:^|[\s'\"])--eval\b"
    r")"
)
_DIAGNOSE_ALLOWED_BINS = frozenset({
    "python", "python3", "py", "pytest",
    "gradlew", "gradle", "mvn", "mvnw",
    "cargo", "rustc",
    "npm", "npx", "node",
    "go", "dotnet", "ctest", "cmake",
    "javac", "java",
    "ruff", "mypy", "flake8",
    "tsc", "eslint", "vitest", "jest",
    "git",
})
_DIAGNOSE_ALLOWED_PY_MODULES = frozenset({
    "unittest", "pytest", "py_compile", "compileall",
    "mypy", "ruff", "flake8", "doctest", "json.tool",
})
_DIAGNOSE_ALLOWED_GIT_SUBCMDS = frozenset({
    "status", "diff", "log", "show", "rev-parse", "ls-files",
    "grep", "describe", "shortlog", "blame", "check-ignore",
    "ls-tree", "cat-file", "merge-base", "rev-list",
})
_DIAGNOSE_FORBIDDEN_CHARS = (
    ";", "&", "|", ">", "<", "`", "$", "%", "!", "^",
    "(", ")", "{", "}", "\n", "\r", "#", "~",
)
_CLI_SMART_PUNCT_RE = re.compile(r"[\u2018-\u201f\u2013-\u2015\u2212]")
_CLI_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_CLI_PATH_BAD_CHARS = (
    "\x00", "\x0b", "\x0c", "\u0085", "\u2028", "\u2029",
    "#", "\n", "\r", ";", "&", "|", ">", "<", "`", "$",
    "(", ")", "{", "}", "[", "]", ",", "%", "@", "^",
    '"', "'", "=", "!", "~",
)
_CLI_PATH_BAD_CHARS_QUOTED = tuple(ch for ch in _CLI_PATH_BAD_CHARS if ch not in ("(", ")"))
JAIL_BLOCKED_TEMP_SCRIPT_EXTS = {
    ".py", ".pyw", ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".js", ".mjs", ".cjs", ".vbs", ".wsf", ".exe", ".dll",
}

_ENV_ACE_CACHE = os.environ.get("ACE_CACHE_DIR", "").strip()
ACE_CACHE_DIR = Path(_ENV_ACE_CACHE) if _ENV_ACE_CACHE else (Path(__file__).resolve().parent / "ace_cache")
ACE_STATE_DB = ACE_CACHE_DIR / "ace_state.db"
ACE_PIDS_DIR = ACE_CACHE_DIR / "pids"
ACE_PID_FILE = ACE_CACHE_DIR / "ace_mcp.pid"

WRITE_GUARD_CODE_EXTS = {
    ".py", ".pyw", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hxx", ".inl",
    ".cs", ".java", ".kt", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go",
    ".lua", ".glsl", ".vert", ".frag", ".comp", ".hlsl", ".ps1", ".sh", ".bat",
    ".cmake", ".gradle",
}

READ_BATCH_CODE_EXTS = {
    ".py", ".java", ".cpp", ".cc", ".c", ".h", ".hpp", ".rs",
    ".ts", ".tsx", ".js", ".cs", ".go", ".glsl", ".vsh", ".fsh",
    ".kt", ".lua",
}

PASSIVE_UI_TOOLS = {"update_focus", "update_steps"}

# Functional model-routing override tokens (intentionally allowlisted)
EXPLICIT_FULL_MODEL_RE = re.compile(
    r"(?i)\b(xhigh|full\s+model|keep\s+inherit|no\s+flash|use\s+neon|полную\s+модель|полной\s+модели)\b"
)

# High-judgment cognitive / architecture / adversarial / VETO / audit / RE / specialist roles that MUST stay on full model
HIGH_JUDGMENT_KEEP_RE_MAIN = re.compile(
    r"(?i)(?:^|[^a-zа-яё0-9])("
    r"architect\w*|scientist\w*|critic\w*|skeptic\w*|red[-_ ]?team\w*|arbiter\w*|"
    r"supreme|council|veto(?=$|[^a-zа-яё0-9])|adversarial|art[-_ ]?director|security|vuln\w*|reverse[-_ ]?engineer\w*|"
    r"revers\w*|audit\w*|review\w*|forensic\w*|disasm\w*|exploit\w*|pointer\w*|"
    r"memory[-_ ]?(?:scan\w*|leak\w*)|game[-_ ]?dump|reclass|frida|ghidra|"
    r"quant\w*|diffusion|kernel\w*|cuda(?=$|[^a-zа-яё0-9])|vulkan|dxvk|rage(?=$|[^a-zа-яё0-9])|rtx(?=$|[^a-zа-яё0-9])|"
    r"shader\w*|mixin\w*|engine\w*|compiler\w*|"
    r"physics|physicist\w*|mathematician\w*|economist\w*|balance|principal|lead(?=$|[^a-zа-яё0-9])|senior|"
    r"specialist\w*|ideologue\w*|researcher\w*|verifier\w*|debug\w*|"
    r"refactor\w*|analy[sz]\w*|analyst\w*|planner\w*|design\w*|frontend|backend|"
    r"root[-_ ]?cause|deadlock\w*|race(?=$|[^a-zа-яё0-9])|crash\w*|invariant\w*|diagnos\w*|investigat\w*|concurren\w*|"
    r"optimiz\w*|perf(?:ormance)?(?=$|[^a-zа-яё0-9])|sandbox\w*|bypass\w*|"
    r"entities|tuning|release|governor\w*|builder\w*|implementer\w*|author\w*|fixer\w*|hardener\w*|"
    r"expert\w*|guardian\w*|judge\w*|evaluat\w*|"
    r"высш\w*\s+совет|право\w*\s+вето|критик\w*|скептик\w*|архитектор\w*|архитектур\w*|арт[-_ ]?директор\w*|"
    r"эксперт\w*|аудит\w*|ревью\w*|форензик\w*|реверс\w*|специалист\w*|идеолог\w*|"
    r"исследовател\w*|верификатор\w*|отлад\w*|аналит\w*|анализ\w*|судь\w*|"
    r"первопричин\w*|безопасност\w*|уязвим\w*|проектир\w*|спроектир\w*|дизайн\w*|"
    r"дедлок\w*|гонк\w*|паден\w*|утечк\w*|инвариант\w*|диагностик\w*|расследован\w*|"
    r"рефактор\w*|песочниц\w*|слаб\w*\s+мест\w*|оптимиз\w*|производительн\w*"
    r")"
)
HIGH_JUDGMENT_KEEP_RE = HIGH_JUDGMENT_KEEP_RE_MAIN

WRITER_ROLE_RE = re.compile(
    r"(?i)\b(developer|engineer|coder|implementer|builder|author|writer|refactor\w*|"
    r"fixer|debugger|patcher|разработчик\w*|инженер\w*|программист\w*)\b"
)

ACTIVE_WRITE_INTENT_RE = re.compile(
    r"(?i)(?:\b(?:implement\w*|refactor\w*|rewrit\w*|edit\s+(?:the\s+)?file|modify\s+(?:the\s+)?file|"
    r"write\s+(?:the\s+)?(?:code|file|patch|module|script|class|shader|fix|test)|"
    r"create\s+(?:the\s+)?(?:file|module|class|script|shader)|"
    r"apply\s+(?:the\s+)?(?:patch|fix|edit|changes)|"
    r"patch\s+(?:the\s+)?(?:file|code|binary|class)|"
    r"fix\s+(?:the\s+)?(?:bug|crash|error|issue|leak|code|race)|"
    r"build\s+from\s+scratch|make\s+(?:the\s+)?(?:edits|changes|fixes)|"
    r"реализу\w*|перепиш\w*|отрефактор\w*|внеси\s+правк\w*|отредактир\w*|"
    r"напиши\s+(?:код|модуль|класс|фикс|скрипт|файл)|исправь\s+(?:баг|код|ошибк|утечк)|"
    r"почин\w*|создай\s+(?:файл|модуль|класс))\b|\bc\+\+(?!\w))"
)

NEGATED_WRITE_RE = re.compile(
    r"(?i)(?:\b(?:do\s+not|don'?t|never|without|no)\s+(?:modif\w*|edit\w*|writ\w*|chang\w*|patch\w*|creat\w*|touch\w*)"
    r"|\b(?:не\s+изменя\w*|не\s+меня\w*|не\s+редактир\w*|не\s+пиш\w*|без\s+правок|только\s+чтение|strictly\s+read[- ]?only|read[- ]?only))"
)

# Strictly mechanical retrieval / search / log / telemetry / scout / monitor roles safe for flash
MECHANICAL_RO_RE = re.compile(
    r"(?i)(?:^|[^a-zа-яё0-9])("
    r"research\w*|explor\w*|search\w*|scan\w*|scout\w*|survey\w*|"
    r"logs?(?=$|[^a-zа-яё0-9])|logger|logging|log[-_ ]?(?:reader|collector|scanner|monitor|tail|parser|watch\w*)|"
    r"metric\w*|telemetry|summar\w*|reader|browser|"
    r"fact[-_ ]?(?:check\w*|find\w*|collect\w*|gather\w*)|"
    r"inventory|lookup|monitor\w*|grep|index\w*|"
    r"развед\w*|поиск\w*|монитор\w*|"
    r"сбор[-_ ]?(?:данн\w*|лог\w*|факт\w*|метрик\w*|инфо\w*|телеметр\w*)"
    r")"
)

# Strictly mechanical retrieval regex for TypeName="research" (NEVER broad research/search/explore/поиск!)
STRICT_MECHANICAL_RESEARCH_RE = re.compile(
    r"(?i)(?:^|[^a-zа-яё0-9])("
    r"log[-_ ]?(?:file[-_ ]?)?(?:reader|collector|scanner|monitor|tail|parser|finder|watch\w*)|"
    r"tail\s+log\w*|grep\s+(?:log|only|for\s+lines)|list\s+(?:files|paths)|file\s+inventory|count\s+lines|"
    r"extract\s+urls?|telemetry|inventory|routing\s+probe|"
    r"сбор[-_ ]?(?:данн\w*|лог\w*|факт\w*|метрик\w*|телеметр\w*)|"
    r"инвентаризац\w*|список\s+(?:файлов|путей)|подсч[её]т\s+строк|механическ\w*"
    r")"
)

EXPLICIT_RO_PROMPT_RE = re.compile(
    r"(?i)(read[- ]?only|do\s+not\s+modify|don'?t\s+modify|не\s+изменяй|только\s+чтение|без\s+правок|no\s+edits)"
)

PURE_SLEEP_CMD_RE = re.compile(
    r"(?i)^\s*(?:start-sleep(?:\s+-[a-z]+\s+\d+|\s+\d+)|sleep\s+\d+(?:\.\d+)?|timeout(?:\s+/t)?\s+\d+(?:\s+/nobreak)?)\s*$"
)

# Never auto-park dev servers, watchers, tailers, or interactive daemons (prevents deadlock!)
BG_SERVER_WATCHER_DENY_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:npm|yarn|pnpm|bun)\s+(?:run\s+)?(?:dev|start|serve|watch|preview)\b|"
    r"\b(?:vite|next\s+dev|nuxt\s+dev|uvicorn|gunicorn|flask\s+run|tensorboard|nodemon|live-server)\b|"
    r"http\.server|docker(?:\s+compose|-compose)\s+up\b|adb\s+logcat\b|"
    r"\btail\s+-[a-z]*f\b|\b(?:get-content|gc|cat)\b[^|\r\n]*-wait\b|"
    r"webpack\b[^|\r\n]*--watch\b|\btsc\b[^|\r\n]*(?:--watch|-w\b)|"
    r"cargo\s+watch\b|dotnet\s+watch\b|hugo\s+server\b|\bphp\s+-S\b|\bngrok\b|"
    r"gradle\w*\b[^|\r\n]*--continuous\b|\bserve\b"
    r")"
)

# Mid-task continuation cue at end of a child send_message (prevents premature P1 park on progress pings)
MID_TASK_CONTINUATION_RE = re.compile(
    r"(?i)(?:"
    r"(?:continuing|still\s+working|working\s+on\s+it|продолжаю|сейчас\s+продолжу)(?:\s+(?:[^.!?\r\n]|\.(?=\S)){1,60})?|"
    r"(?:next\s+i\s+will|i\s+will\s+now|will\s+now|proceeding\s+to|moving\s+on\s+to|приступаю\s+к)(?:\s+(?:[^.!?\r\n]|\.(?=\S)){1,80})?"
    r")\s*[.!…]*$"
)

TRUNCATED_TAIL_RE = re.compile(r"<truncated\s+\d+\s+bytes>\s*$")

# Bare single-stage file dump commands without any line cap/filter (handles -Raw/-Encoding before OR after path)
UNBOUNDED_DUMP_CMD_RE = re.compile(
    r"""(?i)^\s*(?:get-content|gc|cat|type)\s+(?:(?:-path|-literalpath|-encoding\s+\S+|-raw)\s+)*(["']?)([^"'\r\n|;&><-]+[^"'\r\n|;&><]*?)\1(?:\s+(?:-raw|-encoding\s+\S+))*\s*$"""
)

SENDER_UUID_RE = re.compile(
    r"sender=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
)

SECRET_REDACT_RE = re.compile(
    r"(?i)(bearer\s+\S+|ya29\.\S+|oauth\S*=\S+|access_token\S*|refresh_token\S*|"
    r"cookie:\s*\S+|authorization:\s*\S+|api[_-]?key\S*=\S+|-----BEGIN [A-Z ]+PRIVATE KEY-----)"
)


def load_config() -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "enabled": True,
        "root_guard_enabled": False,
        "root_soft_tokens": 440000,
        "subagent_advisory_160k_tokens": 160000,
        "subagent_soft_tokens": 340000,
        "subagent_hard_tokens": 440000,
        "auto_park_child_send_message": True,
        "auto_park_min_send_chars": 200,
        "auto_park_bg_run_command": True,
        "post_checkpoint_workingset_enabled": True,
        "cold_wakeup_guard_enabled": True,
        "cold_wakeup_idle_seconds": 3000,
        "cold_wakeup_min_tokens": 150000,
        "max_send_message_chars_warn": 40000,
        "max_consecutive_identical_tool_calls": 3,
        "manage_task_poll_window_sec": 60,
        "manage_task_max_polls_in_window": 2,
        "route_readonly_subagents_to_flash": True,
        "swarm_advisory_guard_enabled": True,
        "swarm_fast_model": "",
        "dedup_unmodified_media_reads": True,
        "auto_generate_contact_sheets": True,
        "folder_image_burst_warn_at": 6,
        "max_video_file_bytes_warn": 8388608,
        "max_cum_video_bytes_warn": 26214400,
        "unique_media_warn_step": 12,
        "text_reread_guard_enabled": True,
        "text_reread_overlap_ratio": 0.85,
        "text_reread_min_bytes": 4096,
        "max_unranged_text_bytes_warn": 28672,
        "max_unranged_text_lines_warn": 450,
        "unbounded_dump_bytes_warn": 25600,
        "pure_sleep_guard_enabled": True,
        "subagent_hard_exploration_brake": True,
        "auto_enable_mcp_on_define_subagent": True,
        "purgatory_advisory_turns": 25,
        "precliff_175k_enabled": True,
        "precliff_175k_tokens": 175000,
        "read_batch_advisory_enabled": True,
        "read_batch_threshold": 6,
        "read_batch_min_bytes": 4096,
        "write_file_edit_guard_enabled": True,
        "ps_and_rewrite_enabled": True,
        "cross_agent_read_advisory_enabled": False,
        "exploratory_streak_advisory_turns": 12,
        "exploratory_streak_min_tokens": 120000,
        "tool_bloat_warn_bytes": 65536,
        "state_db_retention_days": 30,
        "test_overrides": {},
        "autonomy": {
            "mode": "default",
            "authorized_roots": [],
            "protected_paths": [],
            "allow_local_git": True,
            "require_consent_for_external_push": True,
            "forbid_os_elevation": True,
            "auto_checkpoint_enabled": True,
            "max_auto_recovery_attempts": 3,
            "auto_verify_toolchain": True,
            "max_auto_nudges_per_turn": 2,
            "checkpoint_retention_max": 25,
            "checkpoint_max_bytes_mb": 64,
            "post_invocation_fallback": False,
            "contract_epoch": 1,
            "activated_at": 0,
            "activated_by": "",
        },
        "ultracode": {
            "enabled": False,
            "auto_complexity_routing": True,
            "max_tier": "T3",
            "pinned_tier": "",
            "context_pack_max_bytes": 8400,
            "pre_inv_max_bytes": 550,
            "combined_pre_inv_max_bytes": 720,
            "anti_thrash_enabled": True,
            "oscillation_window": 6,
            "reread_thrash_threshold": 3,
            "blind_spot_audit_enabled": True,
            "max_blind_spot_audits_per_turn": 1,
            "workstream_lock_enforcement": True,
            "smart_subagent_routing": True,
            "never_elevate_permissions": True,
            "config_epoch": 1,
            "updated_at": 0,
            "updated_by": "default",
        },
    }
    try:
        if CONFIG_PATH.exists():
            raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                raw_auto = raw.get("autonomy")
                raw_uc = raw.get("ultracode")
                defaults.update(raw)
                auto_merged = dict(defaults["autonomy"])
                if isinstance(raw_auto, dict):
                    auto_merged.update(raw_auto)
                mode_s = str(auto_merged.get("mode") or "default").strip().lower()
                if mode_s not in ("request_review", "default", "auto", "turbo", "admin"):
                    mode_s = "default"
                auto_merged["mode"] = mode_s
                auto_merged["forbid_os_elevation"] = True  # Non-overridable invariant
                auto_merged["max_auto_recovery_attempts"] = max(1, min(10, int(auto_merged.get("max_auto_recovery_attempts", 3))))
                auto_merged["max_auto_nudges_per_turn"] = max(0, min(4, int(auto_merged.get("max_auto_nudges_per_turn", 2))))
                auto_merged["checkpoint_retention_max"] = max(1, min(200, int(auto_merged.get("checkpoint_retention_max", 25))))
                auto_merged["checkpoint_max_bytes_mb"] = max(8, min(512, int(auto_merged.get("checkpoint_max_bytes_mb", 64))))
                defaults["autonomy"] = auto_merged

                uc_merged = dict(defaults["ultracode"])
                if isinstance(raw_uc, dict):
                    uc_merged.update(raw_uc)
                uc_merged["enabled"] = bool(uc_merged.get("enabled", False))
                uc_merged["auto_complexity_routing"] = bool(uc_merged.get("auto_complexity_routing", True))
                mt = str(uc_merged.get("max_tier") or "T3").strip().upper()
                uc_merged["max_tier"] = mt if mt in ("T0", "T1", "T2", "T3") else "T3"
                pt = str(uc_merged.get("pinned_tier") or "").strip().upper()
                uc_merged["pinned_tier"] = pt if pt in ("T0", "T1", "T2", "T3") else ""
                uc_merged["context_pack_max_bytes"] = max(2048, min(8400, int(uc_merged.get("context_pack_max_bytes", 8400))))
                uc_merged["pre_inv_max_bytes"] = max(256, min(600, int(uc_merged.get("pre_inv_max_bytes", 550))))
                uc_merged["combined_pre_inv_max_bytes"] = max(400, min(800, int(uc_merged.get("combined_pre_inv_max_bytes", 720))))
                uc_merged["anti_thrash_enabled"] = bool(uc_merged.get("anti_thrash_enabled", True))
                uc_merged["oscillation_window"] = max(4, min(24, int(uc_merged.get("oscillation_window", 6))))
                uc_merged["reread_thrash_threshold"] = max(2, min(10, int(uc_merged.get("reread_thrash_threshold", 3))))
                uc_merged["blind_spot_audit_enabled"] = bool(uc_merged.get("blind_spot_audit_enabled", True))
                uc_merged["max_blind_spot_audits_per_turn"] = max(0, min(2, int(uc_merged.get("max_blind_spot_audits_per_turn", 1))))
                uc_merged["workstream_lock_enforcement"] = bool(uc_merged.get("workstream_lock_enforcement", True))
                uc_merged["smart_subagent_routing"] = bool(uc_merged.get("smart_subagent_routing", True))
                uc_merged["never_elevate_permissions"] = True  # SEC-12A immutable invariant
                uc_merged["config_epoch"] = max(1, int(uc_merged.get("config_epoch", 1)))
                uc_merged["updated_at"] = max(0, int(uc_merged.get("updated_at", 0)))
                ub = "".join(c for c in str(uc_merged.get("updated_by") or "default") if 32 <= ord(c) <= 126)[:64]
                uc_merged["updated_by"] = ub or "default"
                defaults["ultracode"] = uc_merged
    except Exception:
        pass
    return defaults


def log_event(event: dict[str, Any]) -> None:
    try:
        EVENTS_LOG.parent.mkdir(parents=True, exist_ok=True)
        rec = {"ts": int(time.time()), **event}
        line = json.dumps(rec, ensure_ascii=False)
        line = SECRET_REDACT_RE.sub("<REDACTED>", line)
        with open(EVENTS_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Atomic Cross-Process SQLite WAL State Store (Schema v12, Self-Healing)
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS conv_state (
    cid TEXT PRIMARY KEY,
    seen_checkpoint_step INTEGER NOT NULL DEFAULT -1,
    soft_warned INTEGER NOT NULL DEFAULT 0,
    hard_warned INTEGER NOT NULL DEFAULT 0,
    subagent_hard_brake INTEGER NOT NULL DEFAULT 0,
    cum_video_bytes INTEGER NOT NULL DEFAULT 0,
    unique_media_count INTEGER NOT NULL DEFAULT 0,
    cr_zero_streak INTEGER NOT NULL DEFAULT 0,
    last_cr_eval_gen INTEGER NOT NULL DEFAULT -1,
    purgatory_streak INTEGER NOT NULL DEFAULT 0,
    purgatory_last_gen INTEGER NOT NULL DEFAULT -1,
    purgatory_warned_cp INTEGER NOT NULL DEFAULT -2,
    is_workflow_child INTEGER NOT NULL DEFAULT -1,
    advisory_160k_warned INTEGER NOT NULL DEFAULT 0,
    has_branch_jail INTEGER NOT NULL DEFAULT 0,
    branch_jail_root TEXT NOT NULL DEFAULT '',
    branch_jail_id TEXT NOT NULL DEFAULT '',
    branch_repo_root TEXT NOT NULL DEFAULT '',
    branch_isolation_kind TEXT NOT NULL DEFAULT '',
    full_code_reads_epoch INTEGER NOT NULL DEFAULT 0,
    full_code_reads_bytes INTEGER NOT NULL DEFAULT 0,
    full_code_reads_cp INTEGER NOT NULL DEFAULT -1,
    read_batch_pending INTEGER NOT NULL DEFAULT 0,
    read_batch_warned_cp INTEGER NOT NULL DEFAULT -2,
    precliff_175k_warned_cp INTEGER NOT NULL DEFAULT -2,
    caller_is_ro INTEGER NOT NULL DEFAULT -1,
    last_pr_step INTEGER NOT NULL DEFAULT -1,
    last_pt INTEGER NOT NULL DEFAULT 0,
    delta_1 REAL NOT NULL DEFAULT 0.0,
    delta_2 REAL NOT NULL DEFAULT 0.0,
    delta_3 REAL NOT NULL DEFAULT 0.0,
    cliff_alert_level INTEGER NOT NULL DEFAULT 0,
    cliff_alert_cp INTEGER NOT NULL DEFAULT -2,
    bpt_ema REAL NOT NULL DEFAULT 3.1,
    prev_pending_bytes INTEGER NOT NULL DEFAULT 0,
    exploratory_streak INTEGER NOT NULL DEFAULT 0,
    jail_line0_checked INTEGER NOT NULL DEFAULT 0,
    last_transcript_offset INTEGER NOT NULL DEFAULT 0,
    last_transcript_size INTEGER NOT NULL DEFAULT 0,
    last_transcript_mtime_ns INTEGER NOT NULL DEFAULT 0,
    cached_pr_in INTEGER NOT NULL DEFAULT 0,
    cached_pr_cr INTEGER NOT NULL DEFAULT 0,
    cached_pr_out INTEGER NOT NULL DEFAULT 0,
    cached_last_cp INTEGER NOT NULL DEFAULT -1,
    cached_is_root INTEGER NOT NULL DEFAULT -1,
    cached_pending_bytes INTEGER NOT NULL DEFAULT 0,
    cached_largest_tool_bytes INTEGER NOT NULL DEFAULT 0,
    cached_largest_tool_name TEXT NOT NULL DEFAULT '',
    cached_pr_tcs_csv TEXT NOT NULL DEFAULT '',
    cached_post_tool_idx INTEGER NOT NULL DEFAULT 0,
    est_turns_to_200k INTEGER NOT NULL DEFAULT -1,
    last_velocity INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS defined_subagents (
    cid TEXT NOT NULL,
    name TEXT NOT NULL,
    enable_write_tools INTEGER NOT NULL DEFAULT 0,
    desc_text TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, name)
);
CREATE TABLE IF NOT EXISTS media_reads (
    cid TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    sig TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_path)
);
CREATE TABLE IF NOT EXISTS folder_media (
    cid TEXT NOT NULL,
    norm_dir TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_dir, norm_path)
);
CREATE TABLE IF NOT EXISTS text_reads (
    cid TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL DEFAULT 0,
    sig TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_path, start_line, end_line, byte_offset)
);
CREATE INDEX IF NOT EXISTS idx_text_reads_cid_path ON text_reads(cid, norm_path);
CREATE TABLE IF NOT EXISTS tool_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cid TEXT NOT NULL,
    step_idx INTEGER NOT NULL DEFAULT -1,
    tool_name TEXT NOT NULL,
    call_hash TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_history_cid_id ON tool_history(cid, id DESC);
CREATE TABLE IF NOT EXISTS task_polls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cid TEXT NOT NULL,
    target_key TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_polls_cid_key ON task_polls(cid, target_key, ts);
CREATE TABLE IF NOT EXISTS warned_once (
    cid TEXT NOT NULL,
    warn_key TEXT NOT NULL,
    ts INTEGER NOT NULL,
    PRIMARY KEY (cid, warn_key)
);
CREATE TABLE IF NOT EXISTS parked_steps (
    cid TEXT NOT NULL,
    pr_step INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    ts INTEGER NOT NULL,
    PRIMARY KEY (cid, pr_step)
);
CREATE TABLE IF NOT EXISTS pending_edit_diags (
    cid TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    mutated_at_ns INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    diag_text TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_path)
);
CREATE INDEX IF NOT EXISTS idx_ped_ns ON pending_edit_diags(mutated_at_ns DESC);
CREATE TABLE IF NOT EXISTS semantic_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cid TEXT NOT NULL,
    step_idx INTEGER NOT NULL DEFAULT -1,
    kind TEXT NOT NULL,
    target_key TEXT NOT NULL,
    aux_hash TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sem_ev_cid_id ON semantic_events(cid, id DESC);
CREATE TABLE IF NOT EXISTS tool_waste_stats (
    cid TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    calls INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    bloat_events INTEGER NOT NULL DEFAULT 0,
    reread_blocks INTEGER NOT NULL DEFAULT 0,
    loop_blocks INTEGER NOT NULL DEFAULT 0,
    thrash_warnings INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, tool_name)
);
CREATE TABLE IF NOT EXISTS admin_mode_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL DEFAULT 'default'
        CHECK (mode IN ('request_review','default','auto','turbo','admin')),
    contract_epoch INTEGER NOT NULL DEFAULT 1,
    authorized_roots_json TEXT NOT NULL DEFAULT '[]',
    protected_paths_json TEXT NOT NULL DEFAULT '[]',
    allow_local_git INTEGER NOT NULL DEFAULT 1,
    require_consent_for_external_push INTEGER NOT NULL DEFAULT 1,
    forbid_os_elevation INTEGER NOT NULL DEFAULT 1 CHECK (forbid_os_elevation = 1),
    auto_checkpoint_enabled INTEGER NOT NULL DEFAULT 1,
    max_auto_recovery_attempts INTEGER NOT NULL DEFAULT 3,
    auto_verify_toolchain INTEGER NOT NULL DEFAULT 1,
    max_auto_nudges_per_turn INTEGER NOT NULL DEFAULT 2,
    updated_at INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS admin_sessions (
    cid TEXT PRIMARY KEY,
    root_cid TEXT NOT NULL DEFAULT '',
    repo_id TEXT NOT NULL DEFAULT '',
    repo_root TEXT NOT NULL DEFAULT '',
    contract_epoch INTEGER NOT NULL DEFAULT 1,
    phase TEXT NOT NULL DEFAULT 'PLAN'
        CHECK (phase IN ('PLAN','EXECUTE','VERIFY','RECOVER','COMPLETE','BLOCKED')),
    goal_summary TEXT NOT NULL DEFAULT '',
    active_checkpoint_id TEXT NOT NULL DEFAULT '',
    last_good_checkpoint_id TEXT NOT NULL DEFAULT '',
    detected_verify_cmd TEXT NOT NULL DEFAULT '',
    needs_verify INTEGER NOT NULL DEFAULT 0,
    last_verify_rc INTEGER NOT NULL DEFAULT 0,
    last_verify_at INTEGER NOT NULL DEFAULT 0,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    recovery_attempts INTEGER NOT NULL DEFAULT 0,
    last_error_sig TEXT NOT NULL DEFAULT '',
    last_error_summary TEXT NOT NULL DEFAULT '',
    pivot_required INTEGER NOT NULL DEFAULT 0,
    auto_nudge_count INTEGER NOT NULL DEFAULT 0,
    last_nudge_turn_step INTEGER NOT NULL DEFAULT -1,
    last_injected_hash TEXT NOT NULL DEFAULT '',
    last_user_input_hash TEXT NOT NULL DEFAULT '',
    edited_files_count INTEGER NOT NULL DEFAULT 0,
    blocked_ops_count INTEGER NOT NULL DEFAULT 0,
    auto_approved_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_repo ON admin_sessions(repo_id, updated_at DESC);
CREATE TABLE IF NOT EXISTS admin_decisions (
    decision_id TEXT PRIMARY KEY,
    cid TEXT NOT NULL,
    repo_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    choice TEXT NOT NULL,
    alternatives_json TEXT NOT NULL DEFAULT '[]',
    rationale TEXT NOT NULL DEFAULT '',
    affected_files_json TEXT NOT NULL DEFAULT '[]',
    checkpoint_id TEXT NOT NULL DEFAULT '',
    reversible INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','reverted','superseded')),
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_admin_decisions_cid ON admin_decisions(cid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_decisions_repo ON admin_decisions(repo_id, created_at DESC);
CREATE TABLE IF NOT EXISTS admin_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    cid TEXT NOT NULL,
    repo_id TEXT NOT NULL DEFAULT '',
    repo_root TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'sha256_snapshot'
        CHECK (kind IN ('sha256_snapshot','cow_branch')),
    branch_id TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    trigger_reason TEXT NOT NULL DEFAULT '',
    git_head TEXT NOT NULL DEFAULT '',
    manifest_json TEXT NOT NULL DEFAULT '{}',
    storage_dir TEXT NOT NULL DEFAULT '',
    file_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'clean'
        CHECK (status IN ('clean','active','rolled_back','pruned')),
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_admin_checkpoints_repo ON admin_checkpoints(repo_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_checkpoints_cid ON admin_checkpoints(cid, created_at DESC);
CREATE TABLE IF NOT EXISTS admin_recovery_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cid TEXT NOT NULL,
    repo_id TEXT NOT NULL DEFAULT '',
    attempt_no INTEGER NOT NULL DEFAULT 1,
    error_sig TEXT NOT NULL DEFAULT '',
    error_kind TEXT NOT NULL DEFAULT '',
    error_excerpt TEXT NOT NULL DEFAULT '',
    action_taken TEXT NOT NULL DEFAULT '',
    checkpoint_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'pending'
        CHECK (outcome IN ('pending','recovered','failed','escalated')),
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_admin_recovery_cid ON admin_recovery_log(cid, id DESC);
CREATE TABLE IF NOT EXISTS ultracode_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    auto_complexity_routing INTEGER NOT NULL DEFAULT 1,
    max_tier TEXT NOT NULL DEFAULT 'T3' CHECK (max_tier IN ('T0','T1','T2','T3')),
    pinned_tier TEXT NOT NULL DEFAULT '' CHECK (pinned_tier IN ('','T0','T1','T2','T3')),
    context_pack_max_bytes INTEGER NOT NULL DEFAULT 8400,
    pre_inv_max_bytes INTEGER NOT NULL DEFAULT 550,
    combined_pre_inv_max_bytes INTEGER NOT NULL DEFAULT 720,
    anti_thrash_enabled INTEGER NOT NULL DEFAULT 1,
    oscillation_window INTEGER NOT NULL DEFAULT 6,
    reread_thrash_threshold INTEGER NOT NULL DEFAULT 3,
    blind_spot_audit_enabled INTEGER NOT NULL DEFAULT 1,
    max_blind_spot_audits_per_turn INTEGER NOT NULL DEFAULT 1,
    workstream_lock_enforcement INTEGER NOT NULL DEFAULT 1,
    smart_subagent_routing INTEGER NOT NULL DEFAULT 1,
    never_elevate_permissions INTEGER NOT NULL DEFAULT 1 CHECK (never_elevate_permissions = 1),
    config_epoch INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS ultracode_sessions (
    cid TEXT PRIMARY KEY,
    root_cid TEXT NOT NULL DEFAULT '',
    repo_id TEXT NOT NULL DEFAULT '',
    repo_root TEXT NOT NULL DEFAULT '',
    config_epoch INTEGER NOT NULL DEFAULT 1,
    tier TEXT NOT NULL DEFAULT 'T0' CHECK (tier IN ('T0','T1','T2','T3')),
    tier_score INTEGER NOT NULL DEFAULT 0,
    pinned_tier TEXT NOT NULL DEFAULT '' CHECK (pinned_tier IN ('','T0','T1','T2','T3')),
    dwell_turns INTEGER NOT NULL DEFAULT 0,
    mission_id TEXT NOT NULL DEFAULT '',
    last_user_input_hash TEXT NOT NULL DEFAULT '',
    last_injected_hash TEXT NOT NULL DEFAULT '',
    last_injected_anchor_hash TEXT NOT NULL DEFAULT '',
    last_anchor_inject_turn INTEGER NOT NULL DEFAULT 0,
    seen_checkpoint_step INTEGER NOT NULL DEFAULT 0,
    turn_counter INTEGER NOT NULL DEFAULT 0,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    last_error_sig TEXT NOT NULL DEFAULT '',
    oscillation_count INTEGER NOT NULL DEFAULT 0,
    reread_thrash_count INTEGER NOT NULL DEFAULT 0,
    pivot_required INTEGER NOT NULL DEFAULT 0,
    pivot_reason TEXT NOT NULL DEFAULT '',
    edit_history_json TEXT NOT NULL DEFAULT '[]',
    edited_files_json TEXT NOT NULL DEFAULT '[]',
    edited_files_count INTEGER NOT NULL DEFAULT 0,
    distinct_modules_count INTEGER NOT NULL DEFAULT 0,
    last_edit_at INTEGER NOT NULL DEFAULT 0,
    last_verify_pass_at INTEGER NOT NULL DEFAULT 0,
    blind_spot_audit_count INTEGER NOT NULL DEFAULT 0,
    last_audit_turn_step INTEGER NOT NULL DEFAULT -1,
    repo_file_count INTEGER NOT NULL DEFAULT 0,
    cached_max_impact INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ultracode_sessions_repo ON ultracode_sessions(repo_id, updated_at DESC);
CREATE TABLE IF NOT EXISTS ultracode_missions (
    mission_id TEXT PRIMARY KEY,
    cid TEXT NOT NULL DEFAULT '',
    root_cid TEXT NOT NULL DEFAULT '',
    repo_id TEXT NOT NULL DEFAULT '',
    repo_root TEXT NOT NULL DEFAULT '',
    original_goal TEXT NOT NULL DEFAULT '',
    acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
    non_negotiables_json TEXT NOT NULL DEFAULT '[]',
    completed_milestones_json TEXT NOT NULL DEFAULT '[]',
    active_risks_json TEXT NOT NULL DEFAULT '[]',
    revisions_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','completed','abandoned')),
    anchor_sha256 TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ultracode_missions_cid ON ultracode_missions(cid, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_ultracode_missions_repo ON ultracode_missions(repo_id, status, updated_at DESC);
CREATE TABLE IF NOT EXISTS ultracode_workstreams (
    workstream_id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL DEFAULT '',
    cid TEXT NOT NULL DEFAULT '',
    root_cid TEXT NOT NULL DEFAULT '',
    repo_id TEXT NOT NULL DEFAULT '',
    repo_root TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    wave INTEGER NOT NULL DEFAULT 1,
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    owner_cid TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'read_write' CHECK (mode IN ('read_write','read_only','verifier')),
    write_globs_json TEXT NOT NULL DEFAULT '[]',
    read_globs_json TEXT NOT NULL DEFAULT '[]',
    branch_id TEXT NOT NULL DEFAULT '',
    model_tier TEXT NOT NULL DEFAULT 'inherit' CHECK (model_tier IN ('inherit','flash')),
    status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','running','blocked','merged','completed','abandoned')),
    goal TEXT NOT NULL DEFAULT '',
    brief_text TEXT NOT NULL DEFAULT '',
    blocker_reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ultracode_workstreams_repo_status ON ultracode_workstreams(repo_id, status, wave);
CREATE INDEX IF NOT EXISTS idx_ultracode_workstreams_mission ON ultracode_workstreams(mission_id, wave);
CREATE TABLE IF NOT EXISTS ultracode_hypotheses (
    hyp_id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL DEFAULT '',
    cid TEXT NOT NULL DEFAULT '',
    repo_id TEXT NOT NULL DEFAULT '',
    statement TEXT NOT NULL DEFAULT '',
    prediction TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','supported','refuted','superseded')),
    evidence_json TEXT NOT NULL DEFAULT '[]',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ultracode_hypotheses_cid ON ultracode_hypotheses(cid, status, updated_at DESC);
CREATE TABLE IF NOT EXISTS ultracode_reviews (
    review_id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL DEFAULT '',
    cid TEXT NOT NULL DEFAULT '',
    repo_id TEXT NOT NULL DEFAULT '',
    edited_files_json TEXT NOT NULL DEFAULT '[]',
    checks_json TEXT NOT NULL DEFAULT '{}',
    blind_spots_json TEXT NOT NULL DEFAULT '[]',
    verdict TEXT NOT NULL DEFAULT 'pass' CHECK (verdict IN ('pass','fix_required')),
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ultracode_reviews_cid ON ultracode_reviews(cid, created_at DESC);
"""


_DB_SCHEMA_READY_PATH: str = ""
_SCHEMA_TARGET_VERSION = 12


def _is_sqlite_corrupt_exc(exc: BaseException) -> bool:
    if not isinstance(exc, sqlite3.DatabaseError):
        return False
    msg = str(exc).lower()
    if "no such column" in msg or "no such table" in msg:
        return False
    return any(
        needle in msg
        for needle in ("malformed", "not a database", "file is encrypted", "corrupt", "disk i/o error")
    )


def _is_wal_header_corrupt(db_path: Path) -> bool:
    wal = Path(str(db_path) + "-wal")

    def _probe_once() -> bool:
        try:
            with open(wal, "rb") as fh:
                hdr = fh.read(32)
                try:
                    sz = os.fstat(fh.fileno()).st_size
                except OSError:
                    sz = len(hdr)
        except OSError:
            return False
        if len(hdr) == 0 or sz == 0:
            return False
        if len(hdr) < 32 or sz < 32:
            return True
        if hdr[0:3] != b"\x37\x7f\x06" or hdr[3] not in (0x82, 0x83):
            return True
        if int.from_bytes(hdr[4:8], "big") != 3007000:
            return True
        byteorder = "big" if hdr[3] == 0x83 else "little"
        s0 = 0
        s1 = 0
        for off in (0, 8, 16):
            s0 = (s0 + int.from_bytes(hdr[off : off + 4], byteorder) + s1) & 0xFFFFFFFF
            s1 = (s1 + int.from_bytes(hdr[off + 4 : off + 8], byteorder) + s0) & 0xFFFFFFFF
        exp0 = int.from_bytes(hdr[24:28], "big")
        exp1 = int.from_bytes(hdr[28:32], "big")
        return s0 != exp0 or s1 != exp1

    if not _probe_once():
        return False
    time.sleep(0.01)
    return _probe_once()


def _quarantine_corrupt_state_db(db_path: Path) -> bool:
    """SEC-5: Atomically quarantine state.db + -wal + -shm triplet (max 3 .corrupt.* kept) & rebuild clean WAL v12."""
    global _DB_SCHEMA_READY_PATH
    tag = f"{int(time.time())}_{os.getpid()}"
    wal_p = Path(str(db_path) + "-wal")
    shm_p = Path(str(db_path) + "-shm")

    def _move_retry(src: Path, dst: Path) -> bool:
        for _ in range(6):
            try:
                if not src.exists():
                    return True
                os.replace(src, dst)
                return True
            except PermissionError:
                time.sleep(0.01)
            except OSError:
                return False
        return False

    if db_path.exists() and not _move_retry(db_path, Path(f"{db_path}.corrupt.{tag}")):
        return False
    if wal_p.exists():
        if not _move_retry(wal_p, Path(f"{wal_p}.corrupt.{tag}")):
            try:
                wal_p.unlink(missing_ok=True)
            except OSError:
                pass
    if shm_p.exists():
        for _ in range(6):
            try:
                shm_p.unlink(missing_ok=True)
                break
            except PermissionError:
                time.sleep(0.01)
            except OSError:
                break

    for pat in (f"{db_path.name}.corrupt.*", f"{db_path.name}-wal.corrupt.*"):
        try:
            corrupts = sorted(db_path.parent.glob(pat), key=lambda p: p.stat().st_mtime, reverse=True)
            for old in corrupts[3:]:
                try:
                    old.unlink(missing_ok=True)
                except OSError:
                    pass
        except OSError:
            pass

    _DB_SCHEMA_READY_PATH = ""
    return True


def _ensure_state_db_schema_v12(con: sqlite3.Connection) -> None:
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA temp_store=MEMORY")
    con.execute("PRAGMA mmap_size=33554432")
    con.execute("BEGIN IMMEDIATE")
    try:
        uv = int(con.execute("PRAGMA user_version").fetchone()[0])
        if uv >= _SCHEMA_TARGET_VERSION:
            tbls = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            req_tbls = {
                "pending_edit_diags", "semantic_events", "tool_waste_stats",
                "admin_mode_state", "admin_sessions", "admin_decisions",
                "admin_checkpoints", "admin_recovery_log",
                "ultracode_state", "ultracode_sessions", "ultracode_missions",
                "ultracode_workstreams", "ultracode_hypotheses", "ultracode_reviews",
            }
            if req_tbls.issubset(tbls):
                con.execute("COMMIT")
                return
        for stmt in SCHEMA_SQL.split(";"):
            s = stmt.strip()
            if s:
                con.execute(s)
        ped_cols = {r[1] for r in con.execute("PRAGMA table_info(pending_edit_diags)").fetchall()}
        if "updated_at" not in ped_cols:
            con.execute("ALTER TABLE pending_edit_diags ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0")
        con.execute("CREATE INDEX IF NOT EXISTS idx_ped_ns ON pending_edit_diags(mutated_at_ns DESC)")
        cs_cols = {r[1] for r in con.execute("PRAGMA table_info(conv_state)").fetchall()}
        schema_alters = [
            ("purgatory_streak", "INTEGER NOT NULL DEFAULT 0"),
            ("purgatory_last_gen", "INTEGER NOT NULL DEFAULT -1"),
            ("purgatory_warned_cp", "INTEGER NOT NULL DEFAULT -2"),
            ("is_workflow_child", "INTEGER NOT NULL DEFAULT -1"),
            ("advisory_160k_warned", "INTEGER NOT NULL DEFAULT 0"),
            ("has_branch_jail", "INTEGER NOT NULL DEFAULT 0"),
            ("branch_jail_root", "TEXT NOT NULL DEFAULT ''"),
            ("branch_jail_id", "TEXT NOT NULL DEFAULT ''"),
            ("branch_repo_root", "TEXT NOT NULL DEFAULT ''"),
            ("branch_isolation_kind", "TEXT NOT NULL DEFAULT ''"),
            ("full_code_reads_epoch", "INTEGER NOT NULL DEFAULT 0"),
            ("full_code_reads_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("full_code_reads_cp", "INTEGER NOT NULL DEFAULT -1"),
            ("read_batch_pending", "INTEGER NOT NULL DEFAULT 0"),
            ("read_batch_warned_cp", "INTEGER NOT NULL DEFAULT -2"),
            ("precliff_175k_warned_cp", "INTEGER NOT NULL DEFAULT -2"),
            ("caller_is_ro", "INTEGER NOT NULL DEFAULT -1"),
            ("last_pr_step", "INTEGER NOT NULL DEFAULT -1"),
            ("last_pt", "INTEGER NOT NULL DEFAULT 0"),
            ("delta_1", "REAL NOT NULL DEFAULT 0.0"),
            ("delta_2", "REAL NOT NULL DEFAULT 0.0"),
            ("delta_3", "REAL NOT NULL DEFAULT 0.0"),
            ("cliff_alert_level", "INTEGER NOT NULL DEFAULT 0"),
            ("cliff_alert_cp", "INTEGER NOT NULL DEFAULT -2"),
            ("bpt_ema", "REAL NOT NULL DEFAULT 3.1"),
            ("prev_pending_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("exploratory_streak", "INTEGER NOT NULL DEFAULT 0"),
            ("jail_line0_checked", "INTEGER NOT NULL DEFAULT 0"),
            ("last_transcript_offset", "INTEGER NOT NULL DEFAULT 0"),
            ("last_transcript_size", "INTEGER NOT NULL DEFAULT 0"),
            ("last_transcript_mtime_ns", "INTEGER NOT NULL DEFAULT 0"),
            ("cached_pr_in", "INTEGER NOT NULL DEFAULT 0"),
            ("cached_pr_cr", "INTEGER NOT NULL DEFAULT 0"),
            ("cached_pr_out", "INTEGER NOT NULL DEFAULT 0"),
            ("cached_last_cp", "INTEGER NOT NULL DEFAULT -1"),
            ("cached_is_root", "INTEGER NOT NULL DEFAULT -1"),
            ("cached_pending_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("cached_largest_tool_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("cached_largest_tool_name", "TEXT NOT NULL DEFAULT ''"),
            ("cached_pr_tcs_csv", "TEXT NOT NULL DEFAULT ''"),
            ("cached_post_tool_idx", "INTEGER NOT NULL DEFAULT 0"),
            ("est_turns_to_200k", "INTEGER NOT NULL DEFAULT -1"),
            ("last_velocity", "INTEGER NOT NULL DEFAULT 0"),
        ]
        for col_name, col_def in schema_alters:
            if col_name not in cs_cols:
                con.execute(f"ALTER TABLE conv_state ADD COLUMN {col_name} {col_def}")
        if uv < 5:
            con.execute(
                "UPDATE conv_state SET purgatory_warned_cp = -2 "
                "WHERE purgatory_warned_cp = -1 AND purgatory_streak = 0"
            )
        con.execute("INSERT OR IGNORE INTO admin_mode_state(id, mode, updated_at) VALUES (1, 'default', 0)")
        con.execute("INSERT OR IGNORE INTO ultracode_state(id, enabled, never_elevate_permissions, updated_at) VALUES (1, 0, 1, 0)")
        if uv < _SCHEMA_TARGET_VERSION:
            con.execute(f"PRAGMA user_version = {_SCHEMA_TARGET_VERSION}")
        con.execute("COMMIT")
    except Exception:
        if con.in_transaction:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
        raise


_ensure_state_db_schema_v11 = _ensure_state_db_schema_v12
_ensure_state_db_schema_v10 = _ensure_state_db_schema_v12
_ensure_state_db_schema_v9 = _ensure_state_db_schema_v12


def _upsert_tool_waste_stats(
    con: sqlite3.Connection,
    cid: str,
    tool_name: str,
    *,
    calls: int = 0,
    total_bytes: int = 0,
    bloat_events: int = 0,
    reread_blocks: int = 0,
    loop_blocks: int = 0,
    thrash_warnings: int = 0,
) -> None:
    if not cid or not tool_name:
        return
    try:
        con.execute(
            "INSERT INTO tool_waste_stats("
            "cid, tool_name, calls, total_bytes, bloat_events, reread_blocks, loop_blocks, thrash_warnings, updated_at"
            ") VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(cid, tool_name) DO UPDATE SET "
            "calls = calls + excluded.calls, "
            "total_bytes = total_bytes + excluded.total_bytes, "
            "bloat_events = bloat_events + excluded.bloat_events, "
            "reread_blocks = reread_blocks + excluded.reread_blocks, "
            "loop_blocks = loop_blocks + excluded.loop_blocks, "
            "thrash_warnings = thrash_warnings + excluded.thrash_warnings, "
            "updated_at = excluded.updated_at",
            (cid, tool_name, calls, total_bytes, bloat_events, reread_blocks, loop_blocks, thrash_warnings, int(time.time())),
        )
    except Exception:
        pass


def run_state_db_maintenance(db_path: Path | None = None, retention_days: int = 30) -> dict[str, int]:
    """Prune stale >retention_days rows & orphaned pending_edit_diags >30s, then TRUNCATE WAL."""
    target = db_path or STATE_DB
    stats = {"deleted_rows": 0, "stale_diags": 0, "wal_truncated": 0}
    if not target.is_file():
        return stats
    cutoff_sec = int(time.time()) - max(1, int(retention_days)) * 86400
    stale_ns = time.time_ns() - 30_000_000_000
    con = sqlite3.connect(str(target), timeout=3.0, isolation_level=None)
    try:
        con.execute("PRAGMA busy_timeout=3000")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("BEGIN IMMEDIATE")
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        total_del = 0
        if "pending_edit_diags" in tables:
            cur = con.execute(
                "DELETE FROM pending_edit_diags WHERE status = 'pending' AND mutated_at_ns < ?",
                (stale_ns,),
            )
            stats["stale_diags"] = max(0, cur.rowcount)
        for tbl, col in (
            ("tool_history", "ts"),
            ("semantic_events", "ts"),
            ("tool_waste_stats", "updated_at"),
            ("task_polls", "ts"),
            ("warned_once", "ts"),
            ("parked_steps", "ts"),
            ("text_reads", "updated_at"),
            ("media_reads", "updated_at"),
            ("folder_media", "updated_at"),
            ("defined_subagents", "updated_at"),
            ("conv_state", "updated_at"),
        ):
            if tbl in tables:
                cur = con.execute(f"DELETE FROM {tbl} WHERE {col} > 0 AND {col} < ?", (cutoff_sec,))
                total_del += max(0, cur.rowcount)
        con.execute("COMMIT")
        stats["deleted_rows"] = total_del
        try:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            stats["wal_truncated"] = 1
        except sqlite3.DatabaseError:
            pass
    except Exception:
        if con.in_transaction:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
    finally:
        con.close()
    return stats


def _maybe_daily_state_gc(db_path: Path, retention_days: int = 30) -> None:
    try:
        stamp = db_path.parent / ".last_gc_ts"
        now = time.time()
        if stamp.is_file() and (now - stamp.stat().st_mtime) < 86400.0:
            return
        stamp.write_text(str(int(now)), encoding="utf-8")
        run_state_db_maintenance(db_path, retention_days=retention_days)
    except Exception:
        pass


@contextmanager
def db_tx(write: bool = True) -> Iterator[sqlite3.Connection]:
    global _DB_SCHEMA_READY_PATH
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    db_str = str(STATE_DB)

    if _is_wal_header_corrupt(STATE_DB):
        _quarantine_corrupt_state_db(STATE_DB)

    con: sqlite3.Connection | None = None
    for attempt in range(2):
        need_init = (_DB_SCHEMA_READY_PATH != db_str) or (not STATE_DB.exists())
        try:
            con = sqlite3.connect(db_str, timeout=3.0, isolation_level=None)
            con.execute("PRAGMA busy_timeout=3000")
            con.execute("PRAGMA synchronous=NORMAL")
            con.execute("PRAGMA temp_store=MEMORY")
            con.execute("PRAGMA mmap_size=33554432")
            if need_init:
                _ensure_state_db_schema_v12(con)
                _DB_SCHEMA_READY_PATH = db_str
                _maybe_daily_state_gc(STATE_DB, retention_days=30)
            if write:
                con.execute("BEGIN IMMEDIATE")
            break
        except Exception as exc:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
                con = None
            if attempt == 0 and _is_sqlite_corrupt_exc(exc) and _quarantine_corrupt_state_db(STATE_DB):
                continue
            raise

    assert con is not None
    try:
        yield con
        if write and con.in_transaction:
            con.execute("COMMIT")
    except Exception as exc:
        if write and con.in_transaction:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
        if _is_sqlite_corrupt_exc(exc):
            try:
                con.close()
            except Exception:
                pass
            con = None
            _quarantine_corrupt_state_db(STATE_DB)
        raise
    finally:
        if con is not None:
            con.close()


def _ensure_conv_row(con: sqlite3.Connection, cid: str) -> dict[str, Any]:
    row = con.execute(
        "SELECT seen_checkpoint_step, soft_warned, hard_warned, subagent_hard_brake, "
        "cum_video_bytes, unique_media_count, cr_zero_streak, last_cr_eval_gen, "
        "purgatory_streak, purgatory_last_gen, purgatory_warned_cp, "
        "is_workflow_child, advisory_160k_warned, has_branch_jail, "
        "branch_jail_root, branch_jail_id, branch_repo_root, branch_isolation_kind, "
        "full_code_reads_epoch, full_code_reads_bytes, full_code_reads_cp, "
        "read_batch_pending, read_batch_warned_cp, precliff_175k_warned_cp, "
        "caller_is_ro, last_pr_step, last_pt, delta_1, delta_2, delta_3, "
        "cliff_alert_level, cliff_alert_cp, bpt_ema, prev_pending_bytes, "
        "exploratory_streak, jail_line0_checked, est_turns_to_200k, last_velocity "
        "FROM conv_state WHERE cid = ?",
        (cid,),
    ).fetchone()
    if row is None:
        now = int(time.time())
        con.execute(
            "INSERT OR IGNORE INTO conv_state(cid, purgatory_warned_cp, read_batch_warned_cp, "
            "precliff_175k_warned_cp, caller_is_ro, cliff_alert_cp, bpt_ema, prev_pending_bytes, "
            "exploratory_streak, jail_line0_checked, est_turns_to_200k, last_velocity, updated_at) "
            "VALUES(?, -2, -2, -2, -1, -2, 3.1, 0, 0, 0, -1, 0, ?)",
            (cid, now),
        )
        return {
            "seen_checkpoint_step": -1,
            "soft_warned": 0,
            "hard_warned": 0,
            "subagent_hard_brake": 0,
            "cum_video_bytes": 0,
            "unique_media_count": 0,
            "cr_zero_streak": 0,
            "last_cr_eval_gen": -1,
            "purgatory_streak": 0,
            "purgatory_last_gen": -1,
            "purgatory_warned_cp": -2,
            "is_workflow_child": -1,
            "advisory_160k_warned": 0,
            "has_branch_jail": 0,
            "branch_jail_root": "",
            "branch_jail_id": "",
            "branch_repo_root": "",
            "branch_isolation_kind": "",
            "full_code_reads_epoch": 0,
            "full_code_reads_bytes": 0,
            "full_code_reads_cp": -1,
            "read_batch_pending": 0,
            "read_batch_warned_cp": -2,
            "precliff_175k_warned_cp": -2,
            "caller_is_ro": -1,
            "last_pr_step": -1,
            "last_pt": 0,
            "delta_1": 0.0,
            "delta_2": 0.0,
            "delta_3": 0.0,
            "cliff_alert_level": 0,
            "cliff_alert_cp": -2,
            "bpt_ema": 3.1,
            "prev_pending_bytes": 0,
            "exploratory_streak": 0,
            "jail_line0_checked": 0,
            "est_turns_to_200k": -1,
            "last_velocity": 0,
        }
    return {
        "seen_checkpoint_step": int(row[0]),
        "soft_warned": int(row[1]),
        "hard_warned": int(row[2]),
        "subagent_hard_brake": int(row[3]),
        "cum_video_bytes": int(row[4]),
        "unique_media_count": int(row[5]),
        "cr_zero_streak": int(row[6]),
        "last_cr_eval_gen": int(row[7]),
        "purgatory_streak": int(row[8]),
        "purgatory_last_gen": int(row[9]),
        "purgatory_warned_cp": int(row[10]),
        "is_workflow_child": int(row[11]),
        "advisory_160k_warned": int(row[12]),
        "has_branch_jail": int(row[13]),
        "branch_jail_root": str(row[14] or ""),
        "branch_jail_id": str(row[15] or ""),
        "branch_repo_root": str(row[16] or ""),
        "branch_isolation_kind": str(row[17] or ""),
        "full_code_reads_epoch": int(row[18]),
        "full_code_reads_bytes": int(row[19]),
        "full_code_reads_cp": int(row[20]),
        "read_batch_pending": int(row[21]),
        "read_batch_warned_cp": int(row[22]),
        "precliff_175k_warned_cp": int(row[23]),
        "caller_is_ro": int(row[24]),
        "last_pr_step": int(row[25]),
        "last_pt": int(row[26]),
        "delta_1": float(row[27]),
        "delta_2": float(row[28]),
        "delta_3": float(row[29]),
        "cliff_alert_level": int(row[30]),
        "cliff_alert_cp": int(row[31]),
        "bpt_ema": float(row[32]) if row[32] is not None else 3.1,
        "prev_pending_bytes": int(row[33]) if row[33] is not None else 0,
        "exploratory_streak": int(row[34]) if row[34] is not None else 0,
        "jail_line0_checked": int(row[35]) if row[35] is not None else 0,
        "est_turns_to_200k": int(row[36]) if len(row) > 36 and row[36] is not None else -1,
        "last_velocity": int(row[37]) if len(row) > 37 and row[37] is not None else 0,
    }


def _reset_window_on_checkpoint(con: sqlite3.Connection, cid: str, last_cp: int) -> None:
    now = int(time.time())
    con.execute(
        "UPDATE conv_state SET seen_checkpoint_step = ?, soft_warned = 0, hard_warned = 0, "
        "subagent_hard_brake = 0, advisory_160k_warned = 0, cum_video_bytes = 0, unique_media_count = 0, "
        "cr_zero_streak = 0, purgatory_streak = 0, purgatory_last_gen = -1, "
        "full_code_reads_epoch = 0, full_code_reads_bytes = 0, full_code_reads_cp = ?, read_batch_pending = 0, "
        "last_pr_step = -1, last_pt = 0, delta_1 = 0.0, delta_2 = 0.0, delta_3 = 0.0, "
        "cliff_alert_level = 0, cliff_alert_cp = ?, prev_pending_bytes = 0, exploratory_streak = 0, "
        "last_transcript_offset = 0, last_transcript_size = 0, last_transcript_mtime_ns = 0, "
        "cached_last_cp = ?, cached_pending_bytes = 0, cached_largest_tool_bytes = 0, "
        "cached_largest_tool_name = '', cached_pr_tcs_csv = '', cached_post_tool_idx = 0, "
        "est_turns_to_200k = -1, last_velocity = 0, "
        "updated_at = ? WHERE cid = ?",
        (last_cp, last_cp, last_cp, last_cp, now, cid),
    )
    con.execute("DELETE FROM media_reads WHERE cid = ?", (cid,))
    con.execute("DELETE FROM folder_media WHERE cid = ?", (cid,))
    con.execute("DELETE FROM text_reads WHERE cid = ?", (cid,))
    try:
        con.execute("DELETE FROM semantic_events WHERE cid = ?", (cid,))
    except sqlite3.OperationalError:
        pass
    con.execute(
        "DELETE FROM warned_once WHERE cid = ? AND ("
        "warn_key LIKE 'media_%' OR warn_key LIKE 'video_%' OR "
        "warn_key LIKE 'text_%' OR warn_key LIKE 'folder_%')",
        (cid,),
    )


def _is_warned(con: sqlite3.Connection, cid: str, warn_key: str) -> bool:
    return (
        con.execute(
            "SELECT 1 FROM warned_once WHERE cid = ? AND warn_key = ?", (cid, warn_key)
        ).fetchone()
        is not None
    )


def _mark_warned(con: sqlite3.Connection, cid: str, warn_key: str) -> None:
    now = int(time.time())
    con.execute(
        "INSERT OR REPLACE INTO warned_once(cid, warn_key, ts) VALUES(?, ?, ?)",
        (cid, warn_key, now),
    )
    con.execute(
        "DELETE FROM warned_once WHERE cid = ? AND warn_key NOT IN "
        "(SELECT warn_key FROM warned_once WHERE cid = ? ORDER BY ts DESC LIMIT 120)",
        (cid, cid),
    )


def _check_and_mark_warned(con: sqlite3.Connection, cid: str, warn_key: str) -> bool:
    """Return True if already warned previously; otherwise record warning and return False."""
    if _is_warned(con, cid, warn_key):
        return True
    _mark_warned(con, cid, warn_key)
    return False


# ---------------------------------------------------------------------------
# Protobuf Varint / Field Parser + Fast 511MB-Immune Conversation Stats Reader
# ---------------------------------------------------------------------------

def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("truncated varint")


def _parse_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    pos = 0
    n = len(buf)
    out: list[tuple[int, int, Any]] = []
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        fnum = tag >> 3
        wtype = tag & 7
        if fnum == 0:
            break
        if wtype == 0:
            v, pos = _read_varint(buf, pos)
            out.append((fnum, 0, v))
        elif wtype == 1:
            if pos + 8 > n:
                break
            out.append((fnum, 1, int.from_bytes(buf[pos:pos + 8], "little")))
            pos += 8
        elif wtype == 2:
            ln, pos = _read_varint(buf, pos)
            if pos + ln > n:
                break
            out.append((fnum, 2, buf[pos:pos + ln]))
            pos += ln
        elif wtype == 5:
            if pos + 4 > n:
                break
            out.append((fnum, 5, int.from_bytes(buf[pos:pos + 4], "little")))
            pos += 4
        else:
            break
    return out


def parse_gen_metadata_blob(blob: bytes) -> dict[str, Any]:
    res: dict[str, Any] = {
        "in_tok": 0,
        "out_tok": 0,
        "cache_read": 0,
        "think_tok": 0,
        "vis_out_tok": 0,
        "ctx_used": 0,
        "ctx_max": 0,
        "model": "",
        "last_step_index": -1,
    }
    for fn, wt, val in _parse_fields(blob):
        if fn == 1 and wt == 2:
            for sf, swt, sv in _parse_fields(val):
                if sf == 4 and swt == 2:
                    for uf, uwt, uv in _parse_fields(sv):
                        if uf == 2 and uwt == 0:
                            res["in_tok"] = uv
                        elif uf == 3 and uwt == 0:
                            res["out_tok"] = uv
                        elif uf == 5 and uwt == 0:
                            res["cache_read"] = uv
                        elif uf == 9 and uwt == 0:
                            res["think_tok"] = uv
                        elif uf == 10 and uwt == 0:
                            res["vis_out_tok"] = uv
                elif sf == 9 and swt == 2:
                    for nf, nwt, nv in _parse_fields(sv):
                        if nf == 10 and nwt == 2:
                            for cf, cwt, cv in _parse_fields(nv):
                                if cf == 1 and cwt == 0:
                                    res["ctx_used"] = cv
                                elif cf == 4 and cwt == 0:
                                    res["ctx_max"] = cv
                elif sf == 19 and swt == 2:
                    res["model"] = sv.decode("utf-8", errors="replace")
                elif sf == 20 and swt == 2:
                    k = v = ""
                    for kf, kwt, kv in _parse_fields(sv):
                        if kf == 1 and kwt == 2:
                            k = kv.decode("utf-8", errors="replace")
                        elif kf == 2 and kwt == 2:
                            v = kv.decode("utf-8", errors="replace")
                    if k == "last_step_index":
                        try:
                            res["last_step_index"] = int(v)
                        except ValueError:
                            pass
    if res["vis_out_tok"] == 0 and res["out_tok"] > 0:
        res["vis_out_tok"] = max(0, res["out_tok"] - res["think_tok"])
    res["prompt_tokens"] = res["in_tok"] + res["cache_read"]
    return res


def find_conversation_db(cid: str, transcript_path: str = "") -> Path | None:
    if not cid:
        return None
    if transcript_path:
        try:
            tp = Path(transcript_path)
            for parent in tp.parents:
                cand = parent / "conversations" / f"{cid}.db"
                if cand.exists():
                    return cand
        except Exception:
            pass
    for d in CONV_DIRS:
        cand = d / f"{cid}.db"
        if cand.exists():
            return cand
    return None


def _find_transcript_path(cid: str, transcript_path: str = "", full: bool = False) -> Path | None:
    fname = "transcript_full.jsonl" if full else "transcript.jsonl"
    if transcript_path:
        tp = Path(transcript_path)
        if full:
            cand = tp.with_name(fname)
            if cand.exists():
                return cand
        elif tp.exists():
            return tp
    if not cid:
        return None
    for base in BRAIN_DIRS:
        cand = base / cid / ".system_generated" / "logs" / fname
        if cand.exists():
            return cand
    return None


def _read_transcript_line0(cid: str, transcript_path: str = "", max_bytes: int = 65536) -> str:
    tp = _find_transcript_path(cid, transcript_path)
    if tp is None:
        return ""
    try:
        with open(tp, "rb") as f:
            head = f.read(max_bytes).decode("utf-8", errors="replace")
        return head.splitlines()[0] if head else ""
    except Exception:
        return ""


def _extract_parent_cid(cid: str, payload: dict[str, Any], transcript_path: str = "") -> str:
    """
    Extract parentConversationId cleanly even though HookArgsCommon.parent_conversation_id(10)
    is internal_only=1 (scrubbed for external hooks): falls back to transcript line 0 `sender=<uuid>`.
    """
    p = str(payload.get("parentConversationId") or "").strip()
    if p and p != cid:
        return p
    line0 = _read_transcript_line0(cid, transcript_path)
    if line0:
        m = SENDER_UUID_RE.search(line0)
        if m and m.group(1) != cid:
            return m.group(1)
    return ""


def _is_direct_child_subagent(caller_cid: str, recipient_cid: str, transcript_path: str = "") -> bool:
    """O(1) deterministic parent->child check via .system_generated/subagents/<recipient>.json."""
    if not caller_cid or not recipient_cid:
        return False
    if transcript_path:
        try:
            tp = Path(transcript_path)
            sub_marker = tp.parents[1] / "subagents" / f"{recipient_cid}.json"
            if sub_marker.exists():
                return True
        except Exception:
            pass
    for base in BRAIN_DIRS:
        sub_marker = base / caller_cid / ".system_generated" / "subagents" / f"{recipient_cid}.json"
        if sub_marker.exists():
            return True
    return False


def _is_swarm_worker(cid: str, parent_cid: str, transcript_path: str = "") -> bool:
    """100% deterministic /swarm worker detector (protects against NewParkGuardStopHook)."""
    if parent_cid and cid:
        for base in BRAIN_DIRS:
            marker = base / parent_cid / ".system_generated" / "subagents" / f"{cid}.json"
            if marker.exists():
                try:
                    data = json.loads(marker.read_text(encoding="utf-8", errors="replace"))
                    desc = data.get("subagentDescriptor") or data.get("spec") or {}
                    tname = str(desc.get("typeName") or "").strip().lower()
                    role = str(desc.get("role") or "")
                    if tname == "worker" or role.startswith("Swarm Worker"):
                        return True
                except Exception:
                    pass
    line0 = _read_transcript_line0(cid, transcript_path)
    if line0 and (
        "[swarm]" in line0
        or "You have just started. You are @" in line0
        or "recorded on the board as #" in line0
    ):
        return True
    return False


def _detect_workflow_child_from_summaries(
    cid: str, summary_db_path: Path | None = None
) -> int:
    """
    Detect whether `cid` is a `run_workflow` child agent via `conversation_summaries.db`.
    Returns:
      1  if row exists with non-empty raw_summary and protobuf f17 -> f6 (root_conversation_id) != cid
      0  ONLY if row exists with non-empty raw_summary and f17.f6 is absent or == cid
     -1  if DB/row missing, raw_summary NULL/empty, or DB error (NEVER cache 0 on missing row!)
    """
    if not cid:
        return -1
    cands = [summary_db_path] if summary_db_path is not None else [p for p in SUMMARY_DBS if p.is_file()]
    if not cands:
        return -1
    from urllib.parse import quote  # stdlib lazy import (safe with python -S)

    for dbp in cands:
        if dbp is None or not dbp.is_file():
            continue
        con: sqlite3.Connection | None = None
        try:
            uri = "file:" + quote(str(dbp.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=0.3)
            con.execute("PRAGMA busy_timeout=300")
            row = con.execute(
                "SELECT raw_summary FROM conversation_summaries WHERE conversation_id = ?",
                (cid,),
            ).fetchone()
            if row is None:
                continue
            raw = row[0]
            if not raw:
                return -1
            raw_bytes = bytes(raw)
            if not raw_bytes:
                return -1
            for fn, wt, val in _parse_fields(raw_bytes):
                if fn == 17 and wt == 2:
                    for sfn, swt, sval in _parse_fields(val):
                        if sfn == 6 and swt == 2:
                            root_cid = sval.decode("utf-8", errors="replace").strip()
                            if root_cid and root_cid != cid:
                                return 1
            return 0
        except Exception:
            return -1
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
    return -1


_ACE_COMMON_MOD: Any = False
_TILDE_USER_RE = re.compile(r"^~[A-Za-z0-9_.-]+(?:[\\/]|$)")


def _get_ace_common() -> Any | None:
    """Lazy-load ace_common from scripts_dir (0 ms cost when not called; None in standalone fallback)."""
    global _ACE_COMMON_MOD
    if _ACE_COMMON_MOD is not False:
        return _ACE_COMMON_MOD
    try:
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import ace_common  # type: ignore[import-not-found]
        _ACE_COMMON_MOD = ace_common
    except Exception:
        _ACE_COMMON_MOD = None
    return _ACE_COMMON_MOD


_ACE_ADMIN_MOD: Any = False


def _get_ace_admin() -> Any | None:
    """Lazy-load ace_admin from scripts_dir (0 ms cost in non-admin modes)."""
    global _ACE_ADMIN_MOD
    if _ACE_ADMIN_MOD is not False:
        return _ACE_ADMIN_MOD
    try:
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import ace_admin  # type: ignore[import-not-found]
        _ACE_ADMIN_MOD = ace_admin
    except Exception:
        _ACE_ADMIN_MOD = None
    return _ACE_ADMIN_MOD


_ACE_ULTRACODE_MOD: Any = False


def _get_ace_ultracode() -> Any | None:
    """Lazy-load ace_ultracode from scripts_dir (0 ms / 0 imports when UltraCode is OFF)."""
    global _ACE_ULTRACODE_MOD
    if _ACE_ULTRACODE_MOD is not False:
        return _ACE_ULTRACODE_MOD
    try:
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import ace_ultracode  # type: ignore[import-not-found]
        _ACE_ULTRACODE_MOD = ace_ultracode
    except Exception:
        _ACE_ULTRACODE_MOD = None
    return _ACE_ULTRACODE_MOD


def _has_tilde_prefix(path_str: str) -> bool:
    ac = _get_ace_common()
    if ac is not None and hasattr(ac, "has_tilde_prefix"):
        return bool(ac.has_tilde_prefix(path_str))
    if not isinstance(path_str, str):
        return False
    s = path_str.lstrip()
    if not s or s[0] != "~":
        return False
    if s == "~" or s.startswith(("~/", "~\\")):
        return True
    return bool(_TILDE_USER_RE.match(s))


def _validate_safe_jail_path(
    path_str: str, *, allow_abs: bool = True, reject_tilde: bool = True
) -> tuple[bool, str]:
    ac = _get_ace_common()
    if ac is not None and hasattr(ac, "validate_safe_rel_or_abs_path"):
        return ac.validate_safe_rel_or_abs_path(path_str, allow_abs=allow_abs, reject_tilde=reject_tilde)
    if not isinstance(path_str, str) or not path_str.strip():
        return False, "empty_path"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path_str):
        return False, "control_char"
    norm_s = path_str.lstrip().replace("\\", "/")
    if norm_s.startswith(("//?/", "//./")) or norm_s in ("//?", "//."):
        return False, "win_device_or_extended_path"
    if norm_s.startswith("//"):
        return False, "unc_path"
    if reject_tilde and _has_tilde_prefix(path_str):
        return False, "tilde_prefix"
    is_drive_abs = (
        len(path_str) >= 2
        and path_str[1] == ":"
        and path_str[0].isascii()
        and path_str[0].isalpha()
        and (len(path_str) == 2 or path_str[2] in ("\\", "/"))
    )
    remainder = path_str[2:] if is_drive_abs else path_str
    if ":" in remainder:
        return False, "ntfs_ads"
    is_abs = is_drive_abs or path_str.startswith(("/", "\\"))
    if is_abs and not allow_abs:
        return False, "absolute_path_forbidden"
    parts = [seg for seg in re.split(r"[\\/]+", remainder) if seg]
    if not is_abs and (not parts or all(seg == "." for seg in parts)):
        return False, "empty_path"
    for seg in parts:
        if seg == ".":
            continue
        if seg == "..":
            return False, "path_traversal"
        if seg.endswith(".") or seg.endswith(" "):
            return False, "trailing_dot_or_space"
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in _PV_WIN_RESERVED:
            return False, f"reserved_win_name:{stem}"
    return True, ""


def _norm_path_key(path: str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expanduser(path))).rstrip("\\/")


def _real_path_key(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(os.path.realpath(os.path.expanduser(path)))).rstrip("\\/")
    except OSError:
        return _norm_path_key(path)


def _is_under_dir(path_key: str, dir_key: str) -> bool:
    if not path_key or not dir_key:
        return False
    return path_key == dir_key or path_key.startswith(dir_key + os.sep)


def _extract_branch_jail_id(cid: str, transcript_path: str = "", last_user_input: str = "") -> str:
    if last_user_input:
        m = BRANCH_JAIL_TAG_RE.search(last_user_input[:65536])
        if m:
            return m.group(1)
    line0 = _read_transcript_line0(cid, transcript_path, max_bytes=65536)
    if line0:
        m = BRANCH_JAIL_TAG_RE.search(line0[:65536])
        if m:
            return m.group(1)
    return ""


def _lookup_branch_in_ace_state(branch_id: str) -> dict[str, str] | None:
    if not branch_id or not ACE_STATE_DB.is_file():
        return None
    from urllib.parse import quote

    con: sqlite3.Connection | None = None
    try:
        uri = "file:" + quote(str(ACE_STATE_DB.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=1.0)
        con.execute("PRAGMA busy_timeout=1000")
        row = con.execute(
            "SELECT repo_root, jail_root, isolation_kind, base_dir, status "
            "FROM ace_branches WHERE branch_id = ?",
            (branch_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "repo_root": str(row[0] or ""),
            "jail_root": str(row[1] or ""),
            "isolation_kind": str(row[2] or "cow").strip().lower(),
            "base_dir": str(row[3] or ""),
            "status": str(row[4] or ""),
        }
    except Exception:
        return None
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def _ensure_branch_jail_state(
    con: sqlite3.Connection,
    cid: str,
    st: dict[str, Any],
    transcript_path: str = "",
    last_user_input: str = "",
) -> dict[str, Any]:
    """Detect [ACE_BRANCH_JAIL:<branch_id>] once, look up in ace_state.db, and cache in conv_state."""
    if st.get("has_branch_jail") == 1 and st.get("branch_jail_id") and (
        st.get("branch_jail_root") or st.get("branch_isolation_kind") == "readonly"
    ):
        return st
    bid = str(st.get("branch_jail_id") or "") or _extract_branch_jail_id(cid, transcript_path, last_user_input)
    if not bid:
        if int(st.get("jail_line0_checked", 0)) == 0:
            tp_p = _find_transcript_path(cid, transcript_path, full=True) or _find_transcript_path(cid, transcript_path, full=False)
            if tp_p is not None:
                try:
                    with open(tp_p, "rb") as fh:
                        raw_h = fh.read(65536)
                    nl = raw_h.find(b"\n")
                    if nl != -1:
                        l0 = raw_h[:nl].rstrip(b"\r").decode("utf-8", errors="replace")
                        if len(l0) >= 20 and l0.startswith("{") and l0.endswith("}") and not BRANCH_JAIL_TAG_RE.search(l0):
                            con.execute(
                                "UPDATE conv_state SET jail_line0_checked = 1 WHERE cid = ?",
                                (cid,),
                            )
                            st["jail_line0_checked"] = 1
                except Exception:
                    pass
        return st
    binfo = _lookup_branch_in_ace_state(bid)
    if binfo and (binfo.get("jail_root") or binfo.get("isolation_kind") == "readonly"):
        jail_root = binfo["jail_root"]
        repo_root = binfo["repo_root"]
        iso_kind = binfo["isolation_kind"] or "cow"
        now = int(time.time())
        con.execute(
            "UPDATE conv_state SET has_branch_jail = 1, branch_jail_root = ?, branch_jail_id = ?, "
            "branch_repo_root = ?, branch_isolation_kind = ?, "
            "is_workflow_child = CASE WHEN is_workflow_child = -1 THEN 1 ELSE is_workflow_child END, "
            "updated_at = ? WHERE cid = ?",
            (jail_root, bid, repo_root, iso_kind, now, cid),
        )
        st["has_branch_jail"] = 1
        st["branch_jail_root"] = jail_root
        st["branch_jail_id"] = bid
        st["branch_repo_root"] = repo_root
        st["branch_isolation_kind"] = iso_kind
        if st.get("is_workflow_child") == -1:
            st["is_workflow_child"] = 1
        return st
    # Tag was explicitly present, but ace_state.db lookup failed -> fail-closed in-memory (retry lookup next turn!)
    st["has_branch_jail"] = 1
    st["branch_jail_id"] = bid
    return st


def _auto_stage_cow_for_jail(
    branch_id: str, abs_target: str, repo_root: str, jail_root: str
) -> tuple[bool, str, str]:
    """Auto-stage a CoW branch file via ace_branch.auto_stage_cow_file with clean self-contained fallback."""
    try:
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import ace_branch  # type: ignore[import-not-found]
        if hasattr(ace_branch, "auto_stage_cow_file"):
            return ace_branch.auto_stage_cow_file(branch_id, abs_target)
    except ImportError:
        pass
    except Exception as exc:
        return False, "", f"ace_branch.auto_stage_cow_file failed: {exc}"

    # Self-contained CoW fallback (creates immutable base/<rel> + writable stage/<rel> in <2 ms)
    try:
        import shutil

        abs_t = os.path.abspath(abs_target)
        abs_r = os.path.abspath(repo_root)
        abs_j = os.path.abspath(jail_root)
        if _is_under_dir(_norm_path_key(abs_t), _norm_path_key(abs_j)):
            rel = os.path.relpath(abs_t, abs_j)
            abs_orig = os.path.normpath(os.path.join(abs_r, rel))
        else:
            rel = os.path.relpath(abs_t, abs_r)
            abs_orig = abs_t
        if rel == ".." or rel.startswith(".." + os.sep) or os.path.isabs(rel):
            return False, "", "path escapes repo_root"
        staged_path = os.path.normpath(os.path.join(abs_j, rel))
        if not _is_under_dir(_norm_path_key(staged_path), _norm_path_key(abs_j)):
            return False, "", "staged path escapes jail_root"
        binfo = _lookup_branch_in_ace_state(branch_id) or {}
        base_dir = binfo.get("base_dir") or os.path.join(os.path.dirname(abs_j.rstrip("\\/")), "base")
        base_path = os.path.normpath(os.path.join(base_dir, rel))
        os.makedirs(os.path.dirname(staged_path), exist_ok=True)
        os.makedirs(os.path.dirname(base_path), exist_ok=True)
        existed = os.path.isfile(abs_orig)
        base_sha = ""
        if existed:
            if not os.path.exists(base_path):
                shutil.copy2(abs_orig, base_path)
            if not os.path.exists(staged_path):
                shutil.copy2(abs_orig, staged_path)
            try:
                with open(base_path, "rb") as bf:
                    base_sha = hashlib.sha256(bf.read()).hexdigest()
            except OSError:
                pass
        # Best-effort record in ace_state.db:ace_branches.staged_files_json
        if ACE_STATE_DB.is_file():
            try:
                bcon = sqlite3.connect(str(ACE_STATE_DB), timeout=1.0, isolation_level=None)
                try:
                    bcon.execute("PRAGMA busy_timeout=1000")
                    bcon.execute("BEGIN IMMEDIATE")
                    brow = bcon.execute(
                        "SELECT staged_files_json FROM ace_branches WHERE branch_id = ?", (branch_id,)
                    ).fetchone()
                    if brow is not None:
                        smap = json.loads(brow[0] or "{}")
                        if not isinstance(smap, dict):
                            smap = {}
                        rel_key = rel.replace("\\", "/")
                        if rel_key not in smap:
                            smap[rel_key] = {
                                "existed": existed,
                                "base_sha256": base_sha,
                                "base_path": base_path if existed else "",
                                "stage_path": staged_path,
                            }
                            bcon.execute(
                                "UPDATE ace_branches SET staged_files_json = ?, updated_at = ? WHERE branch_id = ?",
                                (json.dumps(smap, ensure_ascii=False), time.time(), branch_id),
                            )
                    bcon.execute("COMMIT")
                except Exception:
                    if bcon.in_transaction:
                        bcon.execute("ROLLBACK")
                finally:
                    bcon.close()
            except Exception:
                pass
        return True, staged_path, ""
    except Exception as exc:
        return False, "", str(exc)


def _enforce_branch_jail_file_op(
    cid: str, tname: str, target: str, st: dict[str, Any]
) -> dict[str, Any] | None:
    """
    HARD PreToolUse Branch Path-Jail for edit_file / write_file.
    Returns a hook decision dict when jailed, or None if conversation is not jailed.
    """
    if not st.get("has_branch_jail"):
        return None
    bid = str(st.get("branch_jail_id") or "")
    jail_root = str(st.get("branch_jail_root") or "")
    repo_root = str(st.get("branch_repo_root") or "")
    iso_kind = str(st.get("branch_isolation_kind") or "cow").strip().lower()

    if iso_kind == "readonly":
        log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": "readonly_branch"})
        return {
            "decision": "deny",
            "reason": f"QuotaGuard Branch Path-Jail: branch '{bid}' is read-only; '{tname}' is blocked.",
        }

    if not jail_root:
        log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": "unresolved_jail"})
        return {
            "decision": "deny",
            "reason": (
                f"QuotaGuard Branch Path-Jail: branch '{bid}' jail_root could not be resolved from ace_state.db. "
                f"Writes are blocked to protect the primary workspace."
            ),
        }
    if not target:
        log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": "empty_path"})
        return {
            "decision": "deny",
            "reason": f"QuotaGuard Branch Path-Jail: empty target Path blocked for branch '{bid}'.",
        }

    # SEC-6 & SEC-7: unconditionally reject tilde, Win32 device/extended prefixes, NTFS ADS, '..',
    # trailing dot/space, and reserved Win32 names across ALL isolation modes (cow AND git_worktree)!
    path_ok, path_why = _validate_safe_jail_path(target, allow_abs=True, reject_tilde=True)
    if not path_ok:
        log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": f"unsafe_path:{path_why}"})
        return {
            "decision": "deny",
            "reason": (
                f"QuotaGuard Branch Path-Jail: unsafe target path '{target}' rejected ({path_why}) "
                f"for branch '{bid}'. Target a clean path strictly inside jail_root '{jail_root}'."
            ),
        }

    norm_t = _norm_path_key(target)
    real_t = _real_path_key(target)
    norm_jail = _norm_path_key(jail_root)
    real_jail = _real_path_key(jail_root)
    norm_repo = _norm_path_key(repo_root) if repo_root else ""
    real_repo = _real_path_key(repo_root) if repo_root else ""

    # 1. Strictly inside jail_root (both lexical and realpath) -> register CoW baseline if needed, then ALLOW
    if _is_under_dir(norm_t, norm_jail) and _is_under_dir(real_t, real_jail):
        if iso_kind == "cow":
            ok, _, err = _auto_stage_cow_for_jail(bid, os.path.abspath(target), repo_root, jail_root)
            if not ok:
                log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": f"cow_reg_failed:{err[:80]}"})
                return {
                    "decision": "deny",
                    "reason": f"QuotaGuard Branch Path-Jail: CoW baseline registration failed for '{target}' in branch '{bid}' ({err}).",
                }
        return {"decision": "allow"}

    # 2. Inside repo_root (outside jail_root) -> auto-stage (CoW) or redirect (worktree/git_worktree), NEVER touch primary!
    if norm_repo and (_is_under_dir(norm_t, norm_repo) or _is_under_dir(real_t, real_repo)):
        try:
            rel = os.path.relpath(os.path.abspath(target), os.path.abspath(repo_root))
        except ValueError:
            rel = ".."
        if rel == ".." or rel.startswith(".." + os.sep) or os.path.isabs(rel):
            log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": "relpath_escape"})
            return {
                "decision": "deny",
                "reason": (
                    f"QuotaGuard Branch Path-Jail: target '{target}' escapes repo_root for branch '{bid}'. "
                    f"Write strictly inside jail_root '{jail_root}'."
                ),
            }

        if iso_kind == "cow":
            ok, staged_path, err = _auto_stage_cow_for_jail(bid, os.path.abspath(target), repo_root, jail_root)
            if ok and staged_path and _is_under_dir(_norm_path_key(staged_path), norm_jail) and _is_under_dir(_real_path_key(staged_path), real_jail):
                log_event({
                    "event": "branch_jail_cow_staged",
                    "cid": cid[:12],
                    "branch_id": bid,
                    "tool": tname,
                    "rel": rel.replace("\\", "/")[:120],
                })
                return {"decision": "allow", "overwrite": {"Path": staged_path}}
            log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": f"cow_stage_failed:{err[:80]}"})
            return {
                "decision": "deny",
                "reason": (
                    f"QuotaGuard Branch Path-Jail: CoW auto-stage failed for '{rel}' in branch '{bid}' ({err}). "
                    f"Primary workspace write blocked; stage explicitly inside '{jail_root}'."
                ),
            }

        if iso_kind in ("worktree", "git_worktree"):
            wt_target = os.path.normpath(os.path.join(jail_root, rel))
            if _is_under_dir(_norm_path_key(wt_target), norm_jail) and _is_under_dir(_real_path_key(wt_target), real_jail):
                log_event({
                    "event": "branch_jail_wt_redirected",
                    "cid": cid[:12],
                    "branch_id": bid,
                    "tool": tname,
                    "rel": rel.replace("\\", "/")[:120],
                })
                return {"decision": "allow", "overwrite": {"Path": wt_target}}
            log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": "wt_escape"})
            return {
                "decision": "deny",
                "reason": f"QuotaGuard Branch Path-Jail: worktree redirect escaped jail_root '{jail_root}' for branch '{bid}'.",
            }

        log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": f"unknown_iso:{iso_kind}"})
        return {
            "decision": "deny",
            "reason": f"QuotaGuard Branch Path-Jail: direct write to primary repo '{target}' blocked for branch '{bid}'. Target '{jail_root}' instead.",
        }

    # 3. Arbitrary path outside both jail_root and repo_root: allow ONLY conversation scratch or isolated %TEMP%
    temp_root = _norm_path_key(tempfile.gettempdir())
    branches_root = _norm_path_key(os.path.join(tempfile.gettempdir(), "ace_branches"))
    guard_root = _norm_path_key(str(STATE_DIR))
    in_own_scratch = any(
        _is_under_dir(norm_t, _norm_path_key(str(b / cid / "scratch")))
        for b in BRAIN_DIRS
    )
    target_ext = os.path.splitext(target)[1].lower()
    in_safe_temp = (
        _is_under_dir(norm_t, temp_root)
        and _is_under_dir(real_t, _real_path_key(tempfile.gettempdir()))
        and not _is_under_dir(norm_t, branches_root)
        and not _is_under_dir(real_t, _real_path_key(branches_root))
        and not _is_under_dir(norm_t, guard_root)
        and target_ext not in JAIL_BLOCKED_TEMP_SCRIPT_EXTS
    )
    if (in_own_scratch and target_ext not in JAIL_BLOCKED_TEMP_SCRIPT_EXTS) or in_safe_temp:
        return {"decision": "allow"}

    log_event({"event": "branch_jail_denied", "cid": cid[:12], "branch_id": bid, "tool": tname, "reason": "outside_jail"})
    return {
        "decision": "deny",
        "reason": (
            f"QuotaGuard Branch Path-Jail: write to '{target}' outside jail_root '{jail_root}' is blocked "
            f"for branch '{bid}'. Write strictly inside '{jail_root}'."
        ),
    }


def _extract_drive_paths(norm_cmd: str) -> list[tuple[int, str]]:
    """Extract every drive-letter or %VAR%\\ path occurrence from slash-normalized lowercase cmd.
    Handles attached flags (-oC:\\..., /FoC:\\..., --basetemp:C:\\..., @C:\\...) AND spaces inside
    quoted paths without letting a single quoted string swallow a second drive path.
    """
    out: list[tuple[int, str]] = []
    drive_re = re.compile(r"(?i)(?:[a-z]:\\|%[a-z_][a-z0-9_]*%\\)")
    for m in drive_re.finditer(norm_cmd):
        start = m.start()
        quote_ch = ""
        j = start - 1
        while j >= 0 and norm_cmd[j] not in (" ", "\t", "\r", "\n", ";", "&", "|", "(", ")"):
            if norm_cmd[j] in ("'", '"'):
                quote_ch = norm_cmd[j]
                break
            j -= 1
        if quote_ch:
            pat = r"(?i)(?:[a-z]:\\|%[a-z_][a-z0-9_]*%\\)(?:(?![a-z]:\\|['\"`;&|()<>,]).)*"
        else:
            pat = r"(?i)(?:[a-z]:\\|%[a-z_][a-z0-9_]*%\\)(?:(?![a-z]:\\)[^\s'\"`;&|()<>,])*"
        m_full = re.match(pat, norm_cmd[start:])
        if m_full:
            tok = m_full.group(0).rstrip(".,;:")
            if tok:
                out.append((start, tok))
    return out


def _cmd_mutates_repo_outside_jail(
    cmd: str, repo_root: str, jail_root: str, cwd: str = "", is_run_command: bool = False
) -> tuple[bool, str]:
    """Return (blocked, reason) if shell command could mutate repo_root outside jail_root.

    Hardened fail-closed rules for jailed branch workers:
      1. Collapse repeated slashes (`\\\\` -> `\\`, `/` -> `\\`) before path checks.
      2. Block symlink/junction creation (`mklink`, `-ItemType Junction/SymbolicLink`, `os.symlink`)
         and LOLBin / encoded-command / batch-expansion evasion (`mshta`, `rundll32`, `regsvr32`,
         `bitsadmin`, `certutil`, `wscript`, `cscript`, `-e`/`-ec`/`-en`/`/e`, `%~`, `!VAR!`).
      3. On `run_command` (which ALWAYS executes in primary workspace cwd, NOT jail_root):
         block ANY mutating command OR script interpreter (`python`, `powershell`, `cmd`, `node`, etc.).
         Workers must use `mcp_ace_exec(cwd=jail_root, cmd=...)` or `edit_file`/`write_file`.
      4. On `mcp_ace_exec`:
         - Mutating/script commands require `cwd` strictly inside `jail_root`.
         - Even inside `jail_root`, block `..` traversal, explicit primary `repo_root` paths (outside `jail_root`),
           or invoking script files / writing outputs located outside `jail_root` (including attached drive paths).
         - NEVER whitelist a command merely because `jail_root` or `%TEMP%` appears elsewhere in the text/comment.
    """
    if not cmd:
        return False, ""
    cleaned = JAIL_HARMLESS_REDIR_RE.sub(" ", cmd)

    if JAIL_LINK_RE.search(cleaned):
        return True, "symlink/junction creation is blocked inside branch path-jail"

    ev_m = JAIL_ENCODED_EVASION_RE.search(cleaned)
    if ev_m:
        return True, f"encoded/LOLBin/batch evasion primitive blocked ('{ev_m.group(0).strip()[:40]}')"

    # Unconditionally block shell obfuscation, dynamic reflection, and SEC-8 bypass primitives inside branch path-jail
    # BEFORE is_mut/is_script check (closes S`et-Content, co^py, -as [type]::WriteAllText, %COMSPEC%,
    # ${env:USERPROFILE}, bare ~, git -c/-C, subst/reg/schtasks/netsh/sc.exe, tar -C, PS dot-source, python -c / node -e)!
    if "`" in cleaned or "^" in cleaned:
        return True, "shell obfuscation character ('`' or '^') is blocked inside branch path-jail"
    if re.search(r"(?i)(?:(?:^|[\s'\"(])-as\s+\[|::\s*[a-z_]|%(?:comspec|systemroot|windir|userprofile|appdata|localappdata|temp|tmp)%)", cleaned):
        return True, "dynamic reflection / shell env variable expansion is blocked inside branch path-jail"
    if re.search(r"(?i)(?:\$\{env:[^}]+\}|\$env:[^\s'\"&;|)]+|(?:^|[\s'\"(=])env:[\\/a-z_])", cleaned):
        return True, "PowerShell environment variable/drive expansion ($env: / ${env:} / env:) is blocked inside branch path-jail"
    if re.search(r"(?:^|[\s'\"(=>])~[A-Za-z0-9_.-]*(?=$|[\\/\s'\"&;|)])", cleaned):
        return True, "tilde/home path expansion ('~') is blocked inside branch path-jail"
    if re.search(r"(?i)\bgit(?:\.exe)?\b[^;&|\r\n]*(?:\s-c\S*|--(?:config-env|git-dir|work-tree)(?:=|\b))", cleaned):
        return True, "git -c/-C/--config-env/--git-dir/--work-tree override is blocked inside branch path-jail"
    if re.search(r"(?i)(?:\b(?:subst|reg|schtasks|netsh)\b(?:\.exe)?|\bsc\.exe\b)", cleaned):
        return True, "system/drive-alias utility (subst/reg/schtasks/netsh/sc.exe) is blocked inside branch path-jail"
    if re.search(r"(?i:\btar(?:\.exe)?\b)[^;&|\r\n]*(?:\s-[A-Za-z]*C\S*|\s--directory(?:=|\b))", cleaned):
        return True, "tar -C/--directory escape is blocked inside branch path-jail"
    if re.search(r"(?:^|[;&|(\r\n]\s*)\.\s+[^\s;&|)]", cleaned):
        return True, "PowerShell dot-sourcing ('. <script>') is blocked inside branch path-jail"
    if re.search(
        r"(?i:\b(?:pythonw?(?:3|\d+(?:\.\d+)?)?|pyw?)(?:\.exe)?\b)(?:(?![;&|\r\n]|\s-m\b).)*\s-(?:[A-Za-z]*c)(?:\b|['\"(]|[A-Za-z_])"
        r"|(?i:\bnode(?:\.exe)?\b)[^;&|\r\n]*(?:\s-(?:e|p)\b|\s--(?:eval|print)(?:=|\b))",
        cleaned,
    ):
        return True, "inline script execution (python -c / node -e/--eval/--print) is blocked inside branch path-jail"

    is_mut = bool(JAIL_CMD_MUTATE_RE.search(cleaned))
    is_script = bool(JAIL_SCRIPT_EXEC_RE.search(cleaned))
    if not is_mut and not is_script:
        return False, ""

    # Normalize slashes and collapse `\\+` -> `\` to defeat escaping bypasses like `C:\\repo\\victim.txt`
    norm_cmd = re.sub(r"\\+", r"\\", cleaned.replace("/", "\\")).lower()
    norm_jail = re.sub(r"\\+", r"\\", _norm_path_key(jail_root)).lower() if jail_root else ""
    norm_repo = re.sub(r"\\+", r"\\", _norm_path_key(repo_root)).lower() if repo_root else ""

    # 1. Explicit reference to primary repo_root outside jail_root is ALWAYS blocked on mutating/script cmds
    rem_cmd = norm_cmd.replace(norm_jail, "") if norm_jail else norm_cmd
    if norm_repo and norm_repo in rem_cmd:
        return True, "mutating/script command references primary repo_root outside jail_root"

    # 2. Any `..` traversal on mutating/script commands can escape jail_root -> ALWAYS blocked
    if JAIL_DOTDOT_RE.search(cleaned):
        return True, "parent-directory traversal ('..') is blocked in mutating/script command inside branch path-jail"

    # 3. `run_command` ALWAYS executes with workspace cwd (primary repo_root), NEVER jail_root -> deny mutators/scripts!
    if is_run_command:
        return True, "mutating/script run_command blocked in branch path-jail (use mcp_ace_exec with cwd=jail_root or edit_file/write_file)"

    # 4. For `mcp_ace_exec`: cwd MUST be strictly inside jail_root (both lexical and realpath!)
    cwd_in_jail = bool(
        cwd
        and norm_jail
        and _is_under_dir(_norm_path_key(cwd), _norm_path_key(jail_root))
        and _is_under_dir(_real_path_key(cwd), _real_path_key(jail_root))
    )
    if not cwd_in_jail:
        return True, "mutating/script mcp_ace_exec requires cwd strictly inside jail_root"

    # 5. Even with cwd inside jail_root, block UNC, env/home expansion, drive-root `\Users\...`, and outside-jail paths
    if re.search(r"(?:^|[\s'\"(=])\\\\[^\s'\"`;&|()<>]+", cleaned):
        return True, "UNC network path is blocked in mutating/script command inside branch path-jail"
    env_home_m = re.search(
        r"(?i)(?:\$env:[a-z_][a-z0-9_]*|\$\{?home\}?\b|(?:^|[\s'\"(=])~[\\/]|"
        r"%~|![a-z_][a-z0-9_]*!|"
        r"(?:^|[\s'\"(=])\\(?:[^\\\s'\"`;&|()<>]+\\|[a-z0-9_.-]+\.[a-z0-9]{1,6}(?=$|[\s'\"`;&|()<>])))",
        cleaned.replace("/", "\\"),
    )
    if env_home_m:
        return True, f"outside-jail env/home/drive-root path blocked ('{env_home_m.group(0).strip()[:50]}')"

    safe_tool_bins = {
        "python.exe", "python3.exe", "py.exe", "git.exe", "pytest.exe", "cmake.exe",
        "msbuild.exe", "cl.exe", "javac.exe", "java.exe", "node.exe", "cargo.exe",
        "rustc.exe", "go.exe", "dotnet.exe",
        "gradle.bat", "gradlew.bat", "ninja.exe", "gcc.exe", "g++.exe", "clang.exe",
    }
    for m_start, tok in _extract_drive_paths(norm_cmd):
        if norm_jail and _is_under_dir(tok, norm_jail):
            continue
        base_tok = os.path.basename(tok).lower()
        # ONLY exempt a safe_tool_bins path when it is in command/argv[0] position (start of cmd or after ; & | (),
        # NEVER as an argument or destination of copy/cp/mv/Copy-Item/Move-Item/redirection!
        before_tok = norm_cmd[:m_start].rstrip(" '\"")
        in_cmd_pos = (before_tok == "") or bool(re.search(r"(?:[;&|(\r\n]\s*(?:&\s*)?)$", before_tok))
        if base_tok in safe_tool_bins and in_cmd_pos:
            continue
        return True, f"mutating/script command references path outside jail_root ('{tok[:60]}')"

    return False, ""


def _strip_single_outer_quotes(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        return tok[1:-1]
    return tok


def _has_forbidden_cli_unicode(text: str) -> bool:
    """Reject all control chars (<0x20 or 0x7F..0x9F), non-ASCII-space whitespace
    (\\t, \\n, \\r, \\u00a0, \\u1680, \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f,
    \\u3000, \\u0085, etc.), Unicode format/separator/control categories (Cc/Cf/Cs/Co/Cn/
    Zl/Zp/Zs), smart quotes/dashes (\\u2010-\\u201f, \\u2212), and non-ASCII punctuation /
    fullwidth lookalikes.

    Allows printable ASCII (0x20..0x7E) and legitimate international path letters/marks/digits
    (e.g., non-ASCII folder names with spaces like 'Проект (1)').
    """
    import unicodedata

    for ch in text:
        o = ord(ch)
        if 0x20 <= o <= 0x7E:
            continue
        if o < 0x20 or (0x7F <= o <= 0x9F):
            return True
        if ch.isspace():
            return True
        cat = unicodedata.category(ch)
        if cat in (
            "Cc", "Cf", "Cs", "Co", "Cn",
            "Zl", "Zp", "Zs",
            "Pd", "Pi", "Pf", "Ps", "Pe", "Po",
            "Sm", "Sc", "Sk",
        ):
            return True
        if (0x2010 <= o <= 0x201F) or o == 0x2212 or (0xFF00 <= o <= 0xFFEF):
            return True
    return False


def _unwrap_cli_token(raw_tok: str) -> tuple[bool, str, bool]:
    """Strictly unwrap a single shlex(posix=False) token -> (ok, val, was_quoted).

    Rejects:
      - unmatched or mid-token quotes (' or ")
      - ANY embedded ' or " inside a quoted token (prevents Win32 CommandLineToArgvW arg splitting)
      - trailing backslash '\\' on a quoted token (prevents Win32 CommandLineToArgvW \\" escaping)
    """
    if not raw_tok:
        return False, "", False
    starts_q = raw_tok[0] in ("'", '"')
    ends_q = raw_tok[-1] in ("'", '"')
    if starts_q or ends_q:
        if len(raw_tok) < 2 or raw_tok[0] != raw_tok[-1]:
            return False, "", True
        val = raw_tok[1:-1]
        if '"' in val or "'" in val:
            return False, "", True
        if val.endswith("\\"):
            return False, "", True
        return True, val, True
    if '"' in raw_tok or "'" in raw_tok:
        return False, "", False
    return True, raw_tok, False


def _cmd_refs_repo_outside_jail(cmd: str, repo_root: str, jail_root: str) -> bool:
    if not cmd or not repo_root:
        return False
    norm_cmd = re.sub(r"\\+", r"\\", cmd.replace("/", "\\")).lower()
    norm_repo = re.sub(r"\\+", r"\\", _norm_path_key(repo_root)).lower()
    norm_jail = re.sub(r"\\+", r"\\", _norm_path_key(jail_root)).lower() if jail_root else ""
    rem_cmd = norm_cmd.replace(norm_jail, "") if norm_jail else norm_cmd
    return bool(norm_repo and norm_repo in rem_cmd)


def _is_clean_cli_path(val: str, allow_parens: bool = False) -> bool:
    if not val or val.startswith("-") or val.endswith("\\"):
        return False
    if _has_forbidden_cli_unicode(val):
        return False
    bad = _CLI_PATH_BAD_CHARS_QUOTED if allow_parens else _CLI_PATH_BAD_CHARS
    if any(ch in val for ch in bad):
        return False
    if _CLI_SMART_PUNCT_RE.search(val):
        return False
    return True


def _validate_diagnose_payload(
    cmd: str, repo_root: str, jail_root: str
) -> tuple[bool, str]:
    """Unconditional fail-closed zero-shell argv validator for diagnose verify commands on jailed branches.

    Called by BOTH native mcp_ace_exec(action='diagnose') AND direct ace_vm.py --diagnose CLI.
    Rejects ALL shell chaining/redirection/expansion metacharacters, traversal, outside-jail paths,
    dangerous launchers/flags, and non-allowlisted executables or Python modules.
    """
    import shlex

    raw_cmd = cmd or ""
    s_cmd = raw_cmd.strip()
    if not s_cmd:
        return False, "empty_diagnose_cmd"

    if "\x00" in raw_cmd or raw_cmd.strip(" ") != s_cmd:
        return False, "diagnose_forbidden_whitespace_or_nul"

    if _has_forbidden_cli_unicode(s_cmd):
        return False, "diagnose_forbidden_unicode_or_control"

    if (
        any(ch in s_cmd for ch in _DIAGNOSE_FORBIDDEN_CHARS)
        or "::" in s_cmd
        or _CLI_SMART_PUNCT_RE.search(s_cmd)
    ):
        return False, "diagnose_forbidden_metachar"

    if ".." in s_cmd:
        return False, "diagnose_parent_traversal"

    low = s_cmd.lower()
    if "{repo_root}" in low or "ace_repo_root" in low:
        return False, "diagnose_repo_root_placeholder_or_env"

    if _cmd_refs_repo_outside_jail(s_cmd, repo_root, jail_root):
        return False, "diagnose_refs_repo_root"

    if "\\\\" in s_cmd or "//" in s_cmd:
        return False, "diagnose_unc_or_double_slash"

    if re.search(r"(?i)(?:^|[\s)\]'\"])-as(?=$|[\s\[\('\"])", s_cmd):
        return False, "diagnose_ps_type_cast_as"

    if re.search(r"\[[A-Za-z_][A-Za-z0-9_.\s,+]*\]", s_cmd):
        return False, "diagnose_ps_type_literal"

    if JAIL_DIAGNOSE_LAUNCHER_RE.search(s_cmd):
        return False, "diagnose_disallowed_launcher"

    try:
        raw_argv = shlex.split(s_cmd, posix=False)
    except ValueError:
        return False, "diagnose_unbalanced_quotes"
    if not raw_argv:
        return False, "empty_diagnose_cmd"

    argv: list[str] = []
    for raw_tok in raw_argv:
        tok_ok, tok_val, _tok_q = _unwrap_cli_token(raw_tok)
        if not tok_ok or not tok_val:
            return False, "diagnose_malformed_token_quotes"
        argv.append(tok_val)

    norm_jail = _norm_path_key(jail_root) if jail_root else ""
    real_jail = _real_path_key(jail_root) if jail_root else ""
    norm_repo = _norm_path_key(repo_root) if repo_root else ""
    real_repo = _real_path_key(repo_root) if repo_root else ""

    for tok in argv:
        # 1. Reject leading / or \ root path (relative .\... and ./... are permitted)
        if tok.startswith("/") or tok.startswith("\\"):
            return False, f"diagnose_root_path_or_slash_flag:{tok[:40]}"
        if tok.startswith("./") or tok.startswith(".\\"):
            rest_rel = tok[2:]
            if rest_rel.startswith("/") or rest_rel.startswith("\\"):
                return False, f"diagnose_malformed_rel_path:{tok[:40]}"
        if re.search(r"(?:^@|=|(?<![A-Za-z]):)[\\/]", tok):
            return False, f"diagnose_attached_root_path:{tok[:40]}"

        # 2. Reject ANY drive-letter path [A-Za-z]: anywhere (including -oC:\..., /FoC:\..., --basetemp:C:\..., @C:\...)
        #    unless the extracted path is strictly inside jail_root!
        drive_matches = list(re.finditer(r"(?i)[a-z]:", tok))
        for mi, dm in enumerate(drive_matches):
            pos = dm.start()
            if pos + 2 < len(tok) and tok[pos + 2] in ("\\", "/"):
                end_pos = drive_matches[mi + 1].start() if (mi + 1 < len(drive_matches)) else len(tok)
                cand_seg = tok[pos:end_pos]
                if "," in cand_seg:
                    cand_seg = cand_seg.split(",", 1)[0]
                raw_path = cand_seg.rstrip(".,;:")
                norm_tok = re.sub(r"\\+", r"\\", raw_path.replace("/", "\\"))
                tok_key = _norm_path_key(norm_tok)
                tok_real = _real_path_key(norm_tok)
                in_jail = bool(
                    norm_jail
                    and _is_under_dir(tok_key, norm_jail)
                    and _is_under_dir(tok_real, real_jail)
                )
                in_repo = bool(
                    norm_repo
                    and (_is_under_dir(tok_key, norm_repo) or _is_under_dir(tok_real, real_repo))
                )
                if not in_jail or (in_repo and not in_jail):
                    return False, f"diagnose_abs_path_outside_jail:{raw_path[:60]}"
            else:
                prev_non_alnum = (pos == 0) or (not tok[pos - 1].isalnum())
                attached_short_flag = tok.startswith("-") and pos == 2 and tok[1].isalpha()
                if prev_non_alnum or attached_short_flag:
                    return False, f"diagnose_drive_relative_path:{tok[pos:pos + 40]}"

    # 3. Enforce strict allowed test/build executable allowlist on argv[0] + SEC-2 wrapper integrity
    exe_tok = argv[0].replace("/", "\\")
    exe_base = os.path.basename(exe_tok).lower()
    if not exe_base:
        return False, "diagnose_empty_exe"
    exe_stem = exe_base
    for _ext in (".exe", ".bat", ".cmd"):
        if exe_stem.endswith(_ext):
            exe_stem = exe_stem[:-len(_ext)]
            break
    if exe_stem not in _DIAGNOSE_ALLOWED_BINS:
        return False, f"diagnose_disallowed_executable:{exe_base[:40]}"
    has_exe_sep = ("\\" in exe_tok) or ("/" in argv[0]) or (":" in exe_tok)
    if has_exe_sep:
        if exe_base not in ("gradlew", "gradlew.bat", "mvnw", "mvnw.cmd"):
            return False, f"diagnose_path_qualified_exe_blocked:{exe_tok[:40]}"
        # Only root-level .\gradlew / ./gradlew / gradlew.bat permitted (never nested or outside repo!)
        rel_wrap = exe_tok.lstrip(".\\")
        if "\\" in rel_wrap or rel_wrap.lower() != exe_base:
            return False, f"diagnose_wrapper_nonroot_blocked:{exe_tok[:40]}"
    if exe_stem in ("gradlew", "mvnw"):
        ok_w, why_w = _verify_repo_wrapper_integrity(exe_base, repo_root, jail_root)
        if not ok_w:
            return False, f"diagnose_wrapper_tampered:{why_w}"

    # 4. Enforce safe Python flags & module allowlist for python/python3/py
    if exe_stem in ("python", "python3", "py"):
        if len(argv) < 2:
            return False, "diagnose_python_missing_target"
        py_idx = 1
        py_seen_target = False
        while py_idx < len(argv):
            ptok = argv[py_idx]
            if ptok == "--":
                return False, "diagnose_python_disallowed_flag:--"
            if ptok == "-":
                return False, "diagnose_python_stdin_blocked"
            if ptok.startswith("--"):
                if ptok == "--version":
                    py_seen_target = True
                    py_idx += 1
                    continue
                return False, f"diagnose_python_disallowed_flag:{ptok[:30]}"
            if ptok.startswith("-") and len(ptok) >= 2:
                if exe_stem == "py" and re.fullmatch(r"-[23](?:\.\d+)?(?:-(?:32|64))?", ptok):
                    py_idx += 1
                    continue
                if ptok in ("-W", "-X"):
                    if py_idx + 1 >= len(argv):
                        return False, f"diagnose_python_missing_flag_arg:{ptok}"
                    py_idx += 2
                    continue
                flags_body = ptok[1:]
                handled_m = False
                for ci, fc in enumerate(flags_body):
                    if fc in ("c", "i"):
                        return False, f"diagnose_python_disallowed_flag:-{fc}"
                    if fc == "m":
                        mod_name = flags_body[ci + 1:]
                        if not mod_name:
                            if py_idx + 1 >= len(argv):
                                return False, "diagnose_python_missing_module"
                            mod_name = argv[py_idx + 1]
                            py_idx += 2
                        else:
                            py_idx += 1
                        if mod_name.lower() not in _DIAGNOSE_ALLOWED_PY_MODULES:
                            return False, f"diagnose_python_disallowed_module:{mod_name[:40]}"
                        py_seen_target = True
                        handled_m = True
                        break
                    if fc in ("W", "X"):
                        if ci + 1 == len(flags_body):
                            py_idx += 1
                        break
                    if fc not in ("B", "b", "d", "E", "I", "O", "q", "s", "S", "u", "v", "V"):
                        return False, f"diagnose_python_disallowed_flag:-{fc}"
                if handled_m:
                    break
                if "V" in flags_body:
                    py_seen_target = True
                py_idx += 1
                continue
            if ptok.startswith("@"):
                return False, f"diagnose_python_disallowed_arg:{ptok[:40]}"
            py_seen_target = True
            break
        if not py_seen_target:
            return False, "diagnose_python_missing_target"

    # 5. Enforce strictly read-only git subcommands (no -c/-C/--git-dir/--work-tree)
    if exe_stem == "git":
        git_idx = 1
        git_sub = ""
        while git_idx < len(argv):
            gtok = argv[git_idx]
            if gtok in ("--no-pager", "--literal-pathspecs"):
                git_idx += 1
                continue
            if gtok.startswith("-"):
                return False, f"diagnose_git_disallowed_global_flag:{gtok[:30]}"
            git_sub = gtok.lower()
            break
        if not git_sub or git_sub not in _DIAGNOSE_ALLOWED_GIT_SUBCMDS:
            return False, f"diagnose_git_disallowed_subcmd:{git_sub or 'none'}"
        for gtok in argv[git_idx + 1:]:
            gl = gtok.lower()
            if gl in ("-c", "--ext-diff", "--textconv", "--output", "-o", "--exec", "--upload-pack", "--receive-pack") or gl.startswith(("--output=", "-o", "--exec=", "--config-env")):
                return False, f"diagnose_git_disallowed_flag:{gtok[:30]}"

    # 6. Block inline eval/preload flags for node, npm, npx, cmake, go, dotnet, cargo (parity with ace_branch)
    if exe_stem == "node":
        for ntok in argv[1:]:
            if ntok == "--":
                break
            nl = ntok.lower()
            if nl in ("-e", "--eval", "-p", "--print", "-r", "--require", "--import", "--loader", "--experimental-loader") or nl.startswith(
                ("-e", "-p", "-r", "--eval=", "--print=", "--require=", "--import=", "--loader=", "--experimental-loader=")
            ):
                return False, f"diagnose_node_disallowed_flag:{ntok[:30]}"
    elif exe_stem == "npm":
        if len(argv) < 2 or argv[1].lower() not in ("test", "run", "--version", "-v"):
            return False, f"diagnose_npm_disallowed_subcmd:{argv[1][:30] if len(argv) > 1 else 'none'}"
        for a in argv[1:]:
            al = a.lower()
            if al in ("-c", "--call", "-p", "--package", "-g", "--global", "-y", "--yes", "--script-shell", "--prefix", "--userconfig") or al.startswith(
                ("-c", "--call=", "-p", "--package=", "--script-shell=", "--prefix=", "--userconfig=")
            ):
                return False, f"diagnose_npm_disallowed_flag:{a[:30]}"
    elif exe_stem == "npx":
        for a in argv[1:]:
            al = a.lower()
            if al in ("-c", "--call", "-p", "--package", "-g", "--global", "-y", "--yes", "--script-shell", "--prefix", "--userconfig") or al.startswith(
                ("-c", "--call=", "-p", "--package=", "--script-shell=", "--prefix=", "--userconfig=")
            ):
                return False, f"diagnose_npx_disallowed_flag:{a[:30]}"
    elif exe_stem == "cmake":
        for a in argv[1:]:
            if a.startswith(("-P", "-E")):
                return False, f"diagnose_cmake_disallowed_flag:{a[:30]}"
    elif exe_stem == "go":
        if len(argv) < 2 or argv[1].lower() not in ("test", "build", "vet", "version"):
            return False, f"diagnose_go_disallowed_subcmd:{argv[1][:30] if len(argv) > 1 else 'none'}"
        for a in argv[2:]:
            al = a.lower()
            if al in ("-exec", "-toolexec") or al.startswith(("-exec=", "-toolexec=")):
                return False, f"diagnose_go_disallowed_flag:{a[:30]}"
    elif exe_stem == "dotnet":
        if len(argv) < 2 or argv[1].lower() not in ("test", "build", "--version"):
            return False, f"diagnose_dotnet_disallowed_subcmd:{argv[1][:30] if len(argv) > 1 else 'none'}"
    elif exe_stem == "cargo":
        if len(argv) < 2 or argv[1].lower() not in ("test", "check", "build", "clippy", "--version"):
            return False, f"diagnose_cargo_disallowed_subcmd:{argv[1][:30] if len(argv) > 1 else 'none'}"

    # 7. Final defense-in-depth check via _cmd_mutates_repo_outside_jail
    blocked, why = _cmd_mutates_repo_outside_jail(s_cmd, repo_root, jail_root, cwd=jail_root)
    if blocked:
        return False, why

    return True, "ok"


def _validate_trusted_vm_cli(
    exec_cmd: str,
    bid: str,
    iso_kind: str,
    repo_root: str,
    jail_root: str,
    exec_shell: str = "ps",
) -> tuple[bool, str]:
    """Strict shlex(posix=False) argv validator for self-jailed ACE-VM / ACE-Graph CLI calls.

    Requires exec_shell == 'ps'. Allows ONLY:
      1) Piped PowerShell verbatim here-string (strict newline boundaries, zero smart-quote/CR breakouts):
           @'\n...\n'@ | python <abs>/ace_vm.py [--mode query|patch] [--repo|--cwd X] [--branch-id B] [--timeout N] [--root-cid R]
           @'\n...\n'@ | python <abs>/ace_graph.py bundle <root> --stdin [--max-bytes N] [--root-cid R]
      2) Direct non-piped diagnose:
           python <abs>/ace_vm.py --diagnose '<payload>' --branch-id <exact_bid> [--repo|--cwd X] [--timeout N] [--root-cid R]
         where <payload> is a clean quoted literal (no embedded quotes, no trailing \\) validated by _validate_diagnose_payload(...).
    """
    import shlex

    shell_norm = str(exec_shell or "").strip().lower()
    if shell_norm != "ps":
        return False, f"disallowed_shell:{shell_norm or 'empty'}"

    raw_cmd = exec_cmd or ""
    _s_cmd = raw_cmd.strip()
    if not _s_cmd or not bid:
        return False, "empty_cmd_or_bid"

    if "\x00" in raw_cmd:
        return False, "forbidden_nul_byte"
    if re.search(r"\r(?!\n)", raw_cmd):
        return False, "malformed_herestring_bare_cr"
    if raw_cmd.strip(" \r\n") != _s_cmd:
        return False, "forbidden_edge_whitespace"

    _vm_path_norm = _norm_path_key(str(Path(__file__).resolve().parent / "ace_vm.py"))
    _graph_path_norm = _norm_path_key(str(Path(__file__).resolve().parent / "ace_graph.py"))
    _py_bare_bins = {"python", "python.exe", "py", "py.exe"}
    # '(' and ')' are validated per-token (permitted ONLY inside strictly quoted --repo/--cwd/bundle-root paths)
    _meta_tail = (
        "\x00", "\x0b", "\x0c", "\u0085", "\u2028", "\u2029",
        "#", "\n", "\r", ";", "&", "|", ">", "<", "`", "$",
        "{", "}", "[", "]", ",", "%", "@", "^", "!", "~",
    )

    is_piped = False
    tail_str = ""
    if _s_cmd.startswith("@'"):
        # NEW P0-1: Block smart-quote here-string breakouts (['\u2018-\u201f]@ / @['\u2018-\u201f]),
        # bare CR (\r not followed by \n), and Unicode line breaks (\u0085, \u2028, \u2029)
        if len(re.findall(r"['\u2018-\u201f]@", raw_cmd)) != 1:
            return False, "malformed_herestring_close_marker"
        if len(re.findall(r"@['\u2018-\u201f]", raw_cmd)) != 1:
            return False, "malformed_herestring_open_marker"
        if re.search(r"\r(?!\n)", raw_cmd):
            return False, "malformed_herestring_bare_cr"
        if any(ch in raw_cmd for ch in ("\u0085", "\u2028", "\u2029")):
            return False, "malformed_herestring_unicode_linebreak"
        hs_m = re.match(r"^@'\r?\n([\s\S]*?)\r?\n'@[ ]*\|[ ]*([^\r\n]+)\Z", _s_cmd)
        if not hs_m:
            return False, "malformed_herestring"
        tail_str = hs_m.group(2).strip(" ")
        if (
            not tail_str
            or _has_forbidden_cli_unicode(tail_str)
            or any(ch in tail_str for ch in (*_meta_tail, "="))
            or _CLI_SMART_PUNCT_RE.search(tail_str)
        ):
            return False, "forbidden_metachar_in_piped_tail"
        is_piped = True
    else:
        if (
            _has_forbidden_cli_unicode(_s_cmd)
            or any(ch in _s_cmd for ch in _meta_tail)
            or _CLI_SMART_PUNCT_RE.search(_s_cmd)
        ):
            return False, "forbidden_metachar_in_direct_cmd"
        tail_str = _s_cmd

    try:
        argv = shlex.split(tail_str, posix=False)
    except ValueError:
        return False, "unbalanced_quotes"

    if len(argv) < 2:
        return False, "too_few_args"

    exe_ok, exe_tok, _exe_q = _unwrap_cli_token(argv[0])
    if (
        not exe_ok
        or not exe_tok
        or _has_forbidden_cli_unicode(exe_tok)
        or any(ch in exe_tok for ch in ('"', "'", "=", "(", ")"))
        or _CLI_SMART_PUNCT_RE.search(exe_tok)
        or ".." in exe_tok
    ):
        return False, "malformed_argv0"

    # P0-3: Allow ONLY bare python/py under PowerShell (never searches CWD) OR exact trusted absolute .exe
    if "/" not in exe_tok and "\\" not in exe_tok and ":" not in exe_tok:
        if exe_tok.lower() not in _py_bare_bins:
            return False, f"disallowed_exe:{exe_tok.lower()}"
    else:
        if not os.path.isabs(exe_tok) or not exe_tok.lower().endswith(".exe"):
            return False, f"untrusted_argv0_path:{exe_tok[:80]}"
        exe_norm = _norm_path_key(exe_tok)
        exe_real = _real_path_key(exe_tok)
        _temp_norm = _norm_path_key(tempfile.gettempdir())
        _temp_real = _real_path_key(tempfile.gettempdir())
        _jail_norm = _norm_path_key(jail_root) if jail_root else ""
        _jail_real = _real_path_key(jail_root) if jail_root else ""
        _repo_norm = _norm_path_key(repo_root) if repo_root else ""
        _repo_real = _real_path_key(repo_root) if repo_root else ""
        for _bad_n, _bad_r in ((_jail_norm, _jail_real), (_repo_norm, _repo_real), (_temp_norm, _temp_real)):
            if (_bad_n and _is_under_dir(exe_norm, _bad_n)) or (_bad_r and _is_under_dir(exe_real, _bad_r)):
                return False, "untrusted_argv0_location"
        _trusted_py_exes = {
            _norm_path_key(sys.executable),
            _real_path_key(sys.executable),
            _norm_path_key(r"C:\Windows\py.exe"),
        }
        if exe_norm not in _trusted_py_exes:
            return False, f"untrusted_argv0_exe:{exe_tok[:80]}"

    scr_ok, script_tok, _scr_q = _unwrap_cli_token(argv[1])
    if (
        not scr_ok
        or not script_tok
        or script_tok.startswith("-")
        or _has_forbidden_cli_unicode(script_tok)
        or any(ch in script_tok for ch in ('"', "'", "=", "(", ")"))
        or _CLI_SMART_PUNCT_RE.search(script_tok)
        or ".." in script_tok
        or script_tok.endswith("\\")
    ):
        return False, "malformed_argv1"
    if not os.path.isabs(script_tok):
        return False, "relative_script_path"
    script_norm = _norm_path_key(script_tok)
    if script_norm not in (_vm_path_norm, _graph_path_norm):
        return False, "disallowed_script_path"

    rest = argv[2:]

    # Case 1: ace_graph.py -> strictly read-only `bundle <root> --stdin [--max-bytes N] [--root-cid X]`
    if script_norm == _graph_path_norm:
        if not is_piped:
            return False, "ace_graph_requires_piped_stdin"
        if len(rest) < 3:
            return False, "ace_graph_bundle_too_few_args"
        sub_ok, subcmd, _ = _unwrap_cli_token(rest[0])
        if (
            not sub_ok
            or subcmd.lower() != "bundle"
            or any(ch in subcmd for ch in ('"', "'", "=", "(", ")"))
        ):
            return False, "ace_graph_only_bundle_allowed"
        root_ok, root_arg, root_q = _unwrap_cli_token(rest[1])
        if not root_ok or not _is_clean_cli_path(root_arg, allow_parens=root_q):
            return False, "ace_graph_invalid_root"
        seen_stdin = False
        seen_flags: set[str] = set()
        idx = 2
        while idx < len(rest):
            raw_tok = rest[idx]
            if any(ch in raw_tok for ch in ('"', "'", "=", "(", ")")) or raw_tok in ("-c", "-m"):
                return False, f"ace_graph_disallowed_token:{raw_tok}"
            if raw_tok == "--stdin":
                if "--stdin" in seen_flags:
                    return False, "duplicate_stdin"
                seen_flags.add("--stdin")
                seen_stdin = True
                idx += 1
            elif raw_tok in ("--max-bytes", "--root-cid"):
                if raw_tok in seen_flags or idx + 1 >= len(rest):
                    return False, f"invalid_flag:{raw_tok}"
                val_ok, val, _ = _unwrap_cli_token(rest[idx + 1])
                if (
                    not val_ok
                    or not val
                    or val.startswith("-")
                    or any(ch in val for ch in ('"', "'", "=", "(", ")"))
                ):
                    return False, f"invalid_flag_val:{raw_tok}"
                if raw_tok == "--max-bytes" and not re.fullmatch(r"[0-9]+", val):
                    return False, "invalid_max_bytes"
                if raw_tok == "--root-cid" and not _CLI_SAFE_ID_RE.fullmatch(val):
                    return False, "invalid_root_cid"
                seen_flags.add(raw_tok)
                idx += 2
            else:
                return False, f"ace_graph_unknown_flag:{raw_tok}"
        if not seen_stdin:
            return False, "ace_graph_missing_stdin"
        return True, "trusted_ace_graph_bundle"

    # Case 2: ace_vm.py
    allowed_flags = (
        {"--mode", "--repo", "--cwd", "--branch-id", "--timeout", "--root-cid"}
        if is_piped
        else {"--diagnose", "--repo", "--cwd", "--branch-id", "--timeout", "--root-cid"}
    )
    parsed: dict[str, str] = {}
    idx = 0
    while idx < len(rest):
        flag = rest[idx]
        if any(ch in flag for ch in ('"', "'", "=", "(", ")")) or flag in ("-c", "-m") or flag not in allowed_flags:
            return False, f"ace_vm_disallowed_flag:{flag}"
        if flag in parsed or idx + 1 >= len(rest):
            return False, f"ace_vm_duplicate_or_missing_val:{flag}"
        val_raw = rest[idx + 1]
        if flag == "--diagnose":
            # NEW P0-2 & NEW P0-3: Require quoted literal with NO embedded ' or " AND NO trailing \
            val_ok, val, val_q = _unwrap_cli_token(val_raw)
            if not val_q or not val_ok or not val.strip():
                return False, "ace_vm_diagnose_malformed_quotes"
            if (
                _has_forbidden_cli_unicode(val)
                or any(ch in val for ch in (*_meta_tail, "(", ")"))
                or _CLI_SMART_PUNCT_RE.search(val)
            ):
                return False, "ace_vm_diagnose_forbidden_metachar"
        else:
            val_ok, val, val_q = _unwrap_cli_token(val_raw)
            if (
                not val_ok
                or not val
                or val.startswith("-")
                or val in ("-c", "-m")
                or _has_forbidden_cli_unicode(val)
                or any(ch in val for ch in ('"', "'", "="))
                or (flag not in ("--repo", "--cwd") and any(ch in val for ch in ("(", ")")))
                or _CLI_SMART_PUNCT_RE.search(val)
            ):
                return False, f"ace_vm_invalid_val:{flag}"
            if flag in ("--branch-id", "--root-cid") and not _CLI_SAFE_ID_RE.fullmatch(val):
                return False, f"ace_vm_invalid_id:{flag}"
            if flag == "--timeout" and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", val):
                return False, "ace_vm_invalid_timeout"
            if flag in ("--repo", "--cwd") and not _is_clean_cli_path(val, allow_parens=val_q):
                return False, f"ace_vm_invalid_path:{flag}"
        parsed[flag] = val
        idx += 2

    if "--repo" in parsed and "--cwd" in parsed:
        return False, "ace_vm_duplicate_repo_cwd"

    if is_piped:
        if "--diagnose" in parsed:
            return False, "ace_vm_diagnose_not_allowed_in_pipe"
        mode = parsed.get("--mode", "query").lower()
        if mode == "query":
            if "--branch-id" in parsed and parsed["--branch-id"] != bid:
                return False, "ace_vm_query_branch_mismatch"
            return True, "trusted_ace_vm_query"
        if mode == "patch":
            if iso_kind == "readonly":
                return False, "ace_vm_patch_readonly_branch"
            if parsed.get("--branch-id") != bid:
                return False, "ace_vm_patch_branch_mismatch"
            return True, "trusted_ace_vm_patch"
        return False, f"ace_vm_disallowed_mode:{mode}"

    # Direct non-piped --diagnose
    diag_payload = parsed.get("--diagnose", "").strip()
    if not diag_payload:
        return False, "ace_vm_direct_requires_diagnose"
    if iso_kind == "readonly":
        return False, "ace_vm_diagnose_readonly_branch"
    if parsed.get("--branch-id") != bid:
        return False, "ace_vm_diagnose_branch_mismatch"
    diag_ok, diag_why = _validate_diagnose_payload(diag_payload, repo_root, jail_root)
    if not diag_ok:
        return False, f"ace_vm_diagnose_payload_blocked:{diag_why}"
    return True, "trusted_ace_vm_diagnose"


def _is_line0_subagent(
    cid: str,
    transcript_path: str = "",
    last_user_input: str = "",
    *,
    missing_fallback_to_lui: bool = True,
) -> bool:
    """Fast line-0 check for standard invoke_subagent / swarm child (SYSTEM_MESSAGE / sender= vs USER_INPUT)."""
    first_line = _read_transcript_line0(cid, transcript_path)
    if first_line.startswith("{"):
        try:
            obj = json.loads(first_line)
            t = str(obj.get("type") or "")
            content = str(obj.get("content") or "")
            if "sender=" in content or "sender=" in first_line:
                return True
            if t == "USER_INPUT":
                return False
            if t == "SYSTEM_MESSAGE":
                src = str(obj.get("source") or "")
                if src == "SYSTEM":
                    return True
        except Exception:
            if "sender=" in first_line:
                return True
            if re.search(r'"type"\s*:\s*"USER_INPUT"', first_line):
                return False
            if re.search(r'"type"\s*:\s*"SYSTEM_MESSAGE"', first_line) and re.search(
                r'"source"\s*:\s*"SYSTEM"', first_line
            ):
                return True
    if not missing_fallback_to_lui:
        return False
    return not bool(last_user_input.strip())


def _resolve_workflow_child_state(
    con: sqlite3.Connection,
    cid: str,
    st: dict[str, Any],
    is_std_sub: bool,
) -> int:
    """
    Resolve & cache conv_state.is_workflow_child (-1=unknown, 0=root/std_sub, 1=workflow_child).
    NEVER caches 0 when conversation_summaries.db row is missing or raw_summary is empty!
    """
    has_jail = bool(st.get("has_branch_jail"))
    if has_jail and not is_std_sub:
        if st.get("is_workflow_child") != 1:
            con.execute(
                "UPDATE conv_state SET is_workflow_child = 1, updated_at = ? WHERE cid = ?",
                (int(time.time()), cid),
            )
            st["is_workflow_child"] = 1
        return 1

    cur = int(st.get("is_workflow_child", -1))
    if cur in (0, 1):
        return cur

    if is_std_sub:
        con.execute(
            "UPDATE conv_state SET is_workflow_child = 0, updated_at = ? WHERE cid = ?",
            (int(time.time()), cid),
        )
        st["is_workflow_child"] = 0
        return 0

    det = _detect_workflow_child_from_summaries(cid)
    if det in (0, 1):
        con.execute(
            "UPDATE conv_state SET is_workflow_child = ?, updated_at = ? WHERE cid = ?",
            (det, int(time.time()), cid),
        )
        st["is_workflow_child"] = det
        return det
    # det == -1: missing row / empty raw_summary -> DO NOT cache 0; retry next turn!
    return -1


def _detect_is_subagent(
    cid: str,
    transcript_path: str = "",
    last_user_input: str = "",
    *,
    missing_fallback_to_lui: bool = True,
) -> bool:
    """Detect whether conversation is a child subagent, swarm worker, or run_workflow child vs root chat."""
    if _is_line0_subagent(
        cid,
        transcript_path,
        last_user_input,
        missing_fallback_to_lui=missing_fallback_to_lui,
    ):
        return True
    if _extract_branch_jail_id(cid, transcript_path, last_user_input):
        return True
    if _detect_workflow_child_from_summaries(cid) == 1:
        return True
    return False


def _parse_iso_ts(val: str) -> float:
    if not val:
        return 0.0
    try:
        from datetime import datetime, timezone  # lazy import for faster startup
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def _decode_tc_arg(val: Any) -> Any:
    """Handle both native JSON values (transcript_full) and double-encoded JSON strings (transcript.jsonl)."""
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith('"') and s.endswith('"')) or s in ("true", "false", "null") or (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except Exception:
                return val.strip('"')
        if s.lstrip("-").isdigit():
            try:
                return int(s)
            except Exception:
                return val
    return val


def _read_stats_from_transcript(tp: Path) -> dict[str, Any] | None:
    try:
        st = tp.stat()
        sz = st.st_size
        if sz <= 0:
            return None
        read_bytes = min(sz, 524288)
        with open(tp, "rb") as f:
            f.seek(sz - read_bytes)
            lines = f.read().decode("utf-8", errors="replace").splitlines()
        last_cp_step = -1
        latest_pr: dict[str, Any] | None = None
        for raw in reversed(lines):
            if not raw.startswith("{"):
                continue
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            stype = str(obj.get("type", ""))
            sidx = int(obj.get("step_index", -1))
            if stype == "CHECKPOINT" and last_cp_step < 0:
                last_cp_step = sidx
                if latest_pr is not None:
                    break
            elif stype == "PLANNER_RESPONSE" and "input_tokens" in obj and latest_pr is None:
                latest_pr = obj
                if last_cp_step >= 0:
                    break
        if latest_pr is not None:
            sidx = int(latest_pr.get("step_index", -1))
            in_t = int(latest_pr.get("input_tokens") or 0)
            cr_t = int(latest_pr.get("cache_read_tokens") or 0)
            out_t = int(latest_pr.get("output_tokens") or 0)
            pt = in_t + cr_t
            eff = 0 if (last_cp_step > sidx) else pt
            planner_ts = _parse_iso_ts(str(latest_pr.get("created_at") or ""))
            if planner_ts <= 0.0:
                planner_ts = float(st.st_mtime)
            return {
                "found": True,
                "last_gen_idx": sidx,
                "prompt_tokens": pt,
                "in_tok": in_t,
                "cache_read": cr_t,
                "out_tok": out_t,
                "think_tok": 0,
                "ctx_used": pt,
                "ctx_max": 0,
                "model": str(latest_pr.get("model") or ""),
                "last_gen_step_idx": sidx,
                "last_checkpoint_step_idx": last_cp_step,
                "effective_tokens": eff,
                "last_ts": planner_ts,
            }
    except Exception:
        return None
    return None


def read_live_conv_stats(cid: str, transcript_path: str = "") -> dict[str, Any]:
    out = {
        "found": False,
        "last_gen_idx": -1,
        "prompt_tokens": 0,
        "in_tok": 0,
        "cache_read": 0,
        "out_tok": 0,
        "think_tok": 0,
        "ctx_used": 0,
        "ctx_max": 0,
        "model": "",
        "last_gen_step_idx": -1,
        "last_checkpoint_step_idx": -1,
        "effective_tokens": 0,
        "last_ts": 0.0,
    }
    tp = _find_transcript_path(cid, transcript_path)
    if tp is not None:
        tstats = _read_stats_from_transcript(tp)
        if tstats is not None:
            return tstats

    # Strict 2-step SQLite fallback: filter length(data) <= 16 MiB BEFORE loading blob
    db_path = find_conversation_db(cid, transcript_path)
    if not db_path:
        return out
    con = None
    try:
        db_mtime = float(db_path.stat().st_mtime)
        wal_path = Path(str(db_path) + "-wal")
        if wal_path.exists():
            db_mtime = max(db_mtime, float(wal_path.stat().st_mtime))
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.4)
        cur = con.cursor()
        metas = cur.execute(
            "SELECT idx, length(data) FROM gen_metadata ORDER BY rowid DESC LIMIT 5"
        ).fetchall()
        chosen_idx = None
        for midx, mlen in metas:
            if mlen is not None and 0 < int(mlen) <= 16 * 1024 * 1024:
                chosen_idx = int(midx)
                break
        if chosen_idx is None:
            return out
        row = cur.execute(
            "SELECT idx, data FROM gen_metadata WHERE idx = ?", (chosen_idx,)
        ).fetchone()
        if row and row[1]:
            parsed = parse_gen_metadata_blob(row[1])
            out.update(parsed)
            out["found"] = True
            out["last_ts"] = db_mtime
            last_step = parsed["last_step_index"]
            pr_step = int(row[0])
            if last_step >= 0:
                pr_row = cur.execute(
                    "SELECT idx FROM steps WHERE idx >= ? AND step_type = 15 ORDER BY idx ASC LIMIT 1",
                    (last_step,),
                ).fetchone()
                pr_step = int(pr_row[0]) if (pr_row and pr_row[0] is not None) else (last_step + 1)
            out["last_gen_idx"] = pr_step
            out["last_gen_step_idx"] = pr_step
            cp_row = cur.execute(
                "SELECT idx FROM steps WHERE step_type = 23 ORDER BY idx DESC LIMIT 1"
            ).fetchone()
            cp_idx = int(cp_row[0]) if (cp_row and cp_row[0] is not None) else -1
            out["last_checkpoint_step_idx"] = cp_idx
            if cp_idx > pr_step:
                out["effective_tokens"] = 0
            else:
                out["effective_tokens"] = max(
                    parsed["prompt_tokens"],
                    parsed["ctx_used"] if parsed["prompt_tokens"] == 0 else 0,
                )
    except Exception:
        pass
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
    return out


def _resolve_override(
    cfg: dict[str, Any], cid: str, last_user_input: str = "", transcript_path: str = ""
) -> dict[str, Any]:
    overrides = cfg.get("test_overrides") or {}
    if not isinstance(overrides, dict) or not overrides:
        return {}
    ov = overrides.get(cid) or overrides.get("*")
    if isinstance(ov, dict):
        return ov
    haystack = last_user_input or ""
    tp = _find_transcript_path(cid, transcript_path)
    if not haystack and tp is not None:
        try:
            with open(tp, "rb") as f:
                haystack = f.read(8192).decode("utf-8", errors="replace")
        except Exception:
            haystack = ""
    for k, v in overrides.items():
        if k.startswith("marker:") and k[7:] and k[7:] in haystack and isinstance(v, dict):
            return v
    return {}


# ---------------------------------------------------------------------------
# Pillar 5 Helper: Post-CHECKPOINT Compact Active Working-Set Builder
# ---------------------------------------------------------------------------

def _build_post_cp_workingset_msg(cid: str, transcript_path: str, cp_step: int) -> str:
    """
    Scan pre-checkpoint transcript segment (only when a fresh CHECKPOINT occurs!)
    to build a <250-token hidden working-set index so post-compaction turns don't
    blindly re-read 15 source files. Returns "" if <3 files were touched.
    """
    tp = _find_transcript_path(cid, transcript_path)
    if tp is None:
        return ""
    try:
        sz = tp.stat().st_size
        if sz <= 0:
            return ""
        read_b = min(sz, 2 * 1024 * 1024)
        with open(tp, "rb") as f:
            f.seek(sz - read_b)
            lines = f.read().decode("utf-8", errors="replace").splitlines()
    except Exception:
        return ""

    # Track path -> {"edited": bool, "last_step": int, "min_l": int, "max_l": int, "has_range": bool}
    files: dict[str, dict[str, Any]] = {}
    for raw in lines:
        if not raw.startswith("{") or '"tool_calls"' not in raw:
            continue
        try:
            obj = json.loads(raw)
        except Exception:
            continue
        sidx = int(obj.get("step_index", -1))
        if sidx >= cp_step:
            continue
        if obj.get("type") != "PLANNER_RESPONSE":
            continue
        for tc in (obj.get("tool_calls") or []):
            tname = str(tc.get("name") or "")
            if tname not in ("read_file", "edit_file", "write_file"):
                continue
            raw_a = tc.get("args") or {}
            fpath = str(_decode_tc_arg(raw_a.get("Path")) or "").strip()
            if not fpath:
                continue
            ext = os.path.splitext(fpath)[1].lower()
            if ext in MEDIA_EXTS:
                continue
            norm = os.path.normcase(os.path.abspath(fpath))
            entry = files.get(norm)
            if entry is None:
                entry = {
                    "label": os.path.basename(fpath) or fpath,
                    "edited": False,
                    "last_step": sidx,
                    "min_l": 10**9,
                    "max_l": 0,
                    "has_range": False,
                }
                files[norm] = entry
            entry["last_step"] = max(entry["last_step"], sidx)
            if tname in ("edit_file", "write_file"):
                entry["edited"] = True
            else:
                sl = _decode_tc_arg(raw_a.get("StartLine"))
                el = _decode_tc_arg(raw_a.get("EndLine"))
                try:
                    if sl is not None:
                        s_i = int(sl)
                        e_i = int(el) if el is not None else s_i + 799
                        entry["min_l"] = min(entry["min_l"], s_i)
                        entry["max_l"] = max(entry["max_l"], e_i)
                        entry["has_range"] = True
                except Exception:
                    pass

    if len(files) < 3:
        return ""

    # Prioritize edited files first, then most recently accessed; keep top 14 (<850 chars)
    ordered = sorted(
        files.values(),
        key=lambda e: (1 if e["edited"] else 0, e["last_step"]),
        reverse=True,
    )[:14]

    items: list[str] = []
    for e in ordered:
        tag = "[edited]" if e["edited"] else ""
        rng = f":L{e['min_l']}-{e['max_l']}" if (e["has_range"] and e["max_l"] >= e["min_l"]) else ""
        items.append(f"{e['label']}{rng}{tag}")

    body = ", ".join(items)
    msg = (
        f"[QuotaGuard Post-Checkpoint Working Set ({len(files)} files before step {cp_step})]: "
        f"{body}. Reuse checkpoint summary and pass tight StartLine/EndLine only for lines you need "
        f"to modify instead of blindly re-reading full files."
    )
    return msg[:900]


def _is_python_pid_alive(pid: int, started_at: float = 0.0) -> bool:
    """Verify a Windows PID is alive (WaitForSingleObject == WAIT_TIMEOUT), is python, and matches creation time."""
    if pid <= 4:  # PID 0 (Idle) and PID 4 (System) are never python!
        return False
    try:
        import ctypes
        from ctypes import wintypes

        SYNCHRONIZE = 0x00100000
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        WAIT_TIMEOUT = 0x00000102
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
        ]
        k32.GetProcessTimes.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        h = k32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return False
        try:
            if k32.WaitForSingleObject(h, 0) != WAIT_TIMEOUT:
                return False
            buf = ctypes.create_unicode_buffer(512)
            sz = wintypes.DWORD(512)
            if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)):
                return False
            if "python" not in buf.value.lower():
                return False
            if started_at > 1_600_000_000.0:
                ft_c, ft_e, ft_k, ft_u = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
                if k32.GetProcessTimes(h, ctypes.byref(ft_c), ctypes.byref(ft_e), ctypes.byref(ft_k), ctypes.byref(ft_u)):
                    ft_100ns = (int(ft_c.dwHighDateTime) << 32) | int(ft_c.dwLowDateTime)
                    proc_epoch = (ft_100ns / 1e7) - 11644473600.0
                    # Reject PID reuse if process creation time disagrees by >120s
                    if abs(proc_epoch - started_at) > 120.0:
                        return False
            return True
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def list_live_ace_mcp_pids() -> list[dict[str, Any]]:
    """Return list of live ACE MCP instances across per-PID files (ace_cache/pids/) and legacy ace_mcp.pid."""
    live: list[dict[str, Any]] = []
    seen_pids: set[int] = set()
    candidates: list[tuple[Path, bool]] = []
    try:
        if ACE_PIDS_DIR.is_dir():
            for pf in ACE_PIDS_DIR.glob("ace_mcp.*.pid"):
                candidates.append((pf, True))
    except Exception:
        pass
    if ACE_PID_FILE.is_file():
        candidates.append((ACE_PID_FILE, False))

    now = time.time()
    for pf, can_prune in candidates:
        try:
            info = json.loads(pf.read_text(encoding="utf-8"))
            pid = int(info.get("pid") or 0)
            started_at = float(info.get("started_at") or 0.0)
        except Exception:
            continue
        if pid in seen_pids:
            continue
        if _is_python_pid_alive(pid, started_at):
            seen_pids.add(pid)
            live.append({"pid": pid, "started_at": started_at, "version": str(info.get("version") or "?")})
        elif can_prune:
            # Prune confirmed dead per-PID files older than 5s so stale files don't accumulate
            try:
                if (now - pf.stat().st_mtime) > 5.0:
                    pf.unlink(missing_ok=True)
            except Exception:
                pass
    return live


def is_ace_mcp_alive() -> bool:
    """Verify at least one ACE stdio MCP server PID is alive and is a matching Python process."""
    try:
        return bool(list_live_ace_mcp_pids())
    except Exception:
        return False


def _read_subagent_type_from_parent(parent_cid: str, child_cid: str, transcript_path: str = "") -> str:
    """PIN #1 + NB #7: Read brain/<parent_cid>/.system_generated/subagents/<child_cid>.json -> typeName."""
    if not parent_cid or not child_cid:
        return ""
    search_roots = list(BRAIN_DIRS)
    if transcript_path:
        try:
            tp = Path(transcript_path).resolve()
            # .../<brain_root>/<cid>/.system_generated/logs/transcript.jsonl -> parent^4
            if len(tp.parents) >= 4:
                cand_root = tp.parents[3]
                if cand_root not in search_roots and cand_root.is_dir():
                    search_roots.insert(0, cand_root)
        except Exception:
            pass
    for bdir in search_roots:
        desc_p = bdir / parent_cid / ".system_generated" / "subagents" / f"{child_cid}.json"
        if desc_p.is_file():
            try:
                d = json.loads(desc_p.read_text(encoding="utf-8", errors="replace"))
                for sub_obj in (d.get("subagentDescriptor"), d.get("spec"), d):
                    if isinstance(sub_obj, dict):
                        tn = str(sub_obj.get("typeName") or "").strip().lower()
                        if tn:
                            return tn
            except Exception:
                pass
    return ""


def _resolve_root_cid(cid: str, payload: dict[str, Any], transcript_path: str) -> str:
    """Walk _extract_parent_cid upward to find authoritative root_cid for cross-agent memory scoping."""
    cur = cid
    cur_payload = payload
    cur_tp = transcript_path
    seen = {cur}
    for _ in range(6):
        p = _extract_parent_cid(cur, cur_payload, cur_tp)
        if not p or p in seen:
            break
        seen.add(p)
        cur = p
        cur_payload = {}
        cur_tp = ""
    return cur


_PV_WIN_RESERVED = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})
# SEC-9: Build/test manifest files that can execute arbitrary code hooks during patch_verify commands.
_PV_BUILD_MANIFESTS = frozenset({
    "package.json", "conftest.py", "pyproject.toml", "setup.py", "setup.cfg",
    "cargo.toml", "build.rs", "pom.xml",
    "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "cmakelists.txt", "makefile", "justfile",
})
_PV_SHELL_META_RE = re.compile(r"(&&|\|\||[;|&><`\r\n]|\$\()")
_PV_BATCH_META = ("%", "!", "^")
_PV_UNITTEST_BOOL = frozenset({"-v", "--verbose", "-f", "--failfast", "-b", "--buffer", "-c", "--catch"})
_PV_UNITTEST_PATH = frozenset({"-s", "-t", "--start-directory", "--top-level-directory"})
_PV_UNITTEST_PAT = frozenset({"-k", "-p", "--pattern"})
_PV_PYTEST_BOOL = frozenset({"-q", "-v", "-vv", "-x", "--no-header", "--color=no"})
_PV_PYTEST_TB = frozenset({"--tb=auto", "--tb=long", "--tb=short", "--tb=line", "--tb=native", "--tb=no"})
_PV_GO_BOOL = frozenset({"-v", "-short", "-race"})
_PV_GO_VET_BOOL = frozenset({"-v", "-n", "-x", "-json", "-race", "-all"})
_PV_GO_TAGS_RE = re.compile(r"^[A-Za-z0-9_.,-]+$")
_PV_CARGO_FLAGS = frozenset({"--quiet", "--lib", "--bins", "--tests", "--no-fail-fast"})
_PV_CARGO_CLIPPY_FLAGS = frozenset({
    "--quiet", "-q", "--verbose", "-v", "--locked", "--offline", "--frozen",
    "--workspace", "--all-targets", "--all-features", "--no-default-features",
    "--lib", "--bins", "--tests", "--examples", "--no-fail-fast",
    "--message-format=short", "--message-format=human", "--message-format=json",
})
_PV_CARGO_MSG_FORMATS = frozenset({"short", "human", "json"})
_PV_CARGO_PKG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_PV_CARGO_FEAT_RE = re.compile(r"^[A-Za-z0-9_.,+-]+$")
_PV_CARGO_LINT_RE = re.compile(r"^[A-Za-z0-9_:-]+$")
_PV_TSC_BOOL = frozenset({
    "--noEmit", "--pretty", "--strict", "--skipLibCheck",
    "--noUnusedLocals", "--noUnusedParameters",
})
_PV_DOTNET_BOOL = frozenset({"--no-restore", "--no-build", "--nologo", "--blame"})
_PV_DOTNET_CONFIGS = frozenset({"Debug", "Release"})
_PV_DOTNET_VERBOSITY = frozenset({"q", "quiet", "m", "minimal", "n", "normal", "d", "detailed"})
_PV_DOTNET_FILTER_RE = re.compile(r"^[A-Za-z0-9_.:=~,\-\s]+$")
_PV_NPM_SCRIPT_RE = re.compile(r"^[A-Za-z0-9:_-]+$")
_PV_CARGO_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_:.-]*$")
_PV_GO_TIMEOUT_RE = re.compile(r"^(?:0|\d+(?:ns|us|\u00b5s|ms|s|m|h)(?:\d+(?:ns|us|\u00b5s|ms|s|m|h))*)$")
_TRANSCRIPT_FULL_TAIL_BYTES = 1_048_576  # 1 MiB tail for transcript_full.jsonl


def _sha256_file(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _verify_repo_wrapper_integrity(wrapper_name: str, repo_root: str, jail_root: str) -> tuple[bool, str]:
    """SEC-2: Verify repo wrapper (gradlew/mvnw) + companion dir (gradle/wrapper, .mvn/wrapper) are unmodified & link-free."""
    wlow = wrapper_name.lower()
    if wlow in ("gradlew", "gradlew.bat"):
        parent_rel = "gradle"
        comp_rel = os.path.join("gradle", "wrapper")
    elif wlow in ("mvnw", "mvnw.cmd"):
        parent_rel = ".mvn"
        comp_rel = os.path.join(".mvn", "wrapper")
    else:
        return False, "unknown_wrapper"
    if not repo_root or not os.path.isdir(repo_root):
        return False, "missing_repo_root"
    repo_abs = os.path.abspath(repo_root)
    jail_abs = os.path.abspath(jail_root) if jail_root else ""
    same_root = bool(jail_abs) and (_norm_path_key(jail_abs) == _norm_path_key(repo_abs))

    repo_wrap = os.path.join(repo_abs, wrapper_name)
    if _is_reparse_or_link(repo_wrap) or not os.path.isfile(repo_wrap):
        return False, "repo_wrapper_missing_or_link"
    repo_wrap_sha = _sha256_file(repo_wrap)
    if not repo_wrap_sha:
        return False, "repo_wrapper_unreadable"

    repo_parent = os.path.join(repo_abs, parent_rel)
    if _is_reparse_or_link(repo_parent):
        return False, "repo_companion_parent_reparse"
    repo_comp = os.path.join(repo_abs, comp_rel)
    if _is_reparse_or_link(repo_comp) or not os.path.isdir(repo_comp):
        return False, "repo_companion_missing_or_link"
    # Walk repo companion dir and hash every file (rejecting any reparse/link inside)
    repo_comp_hashes: dict[str, str] = {}
    for dp, dns, fns in os.walk(repo_comp, followlinks=False):
        if _is_reparse_or_link(dp):
            return False, "repo_companion_reparse"
        for d in dns:
            if _is_reparse_or_link(os.path.join(dp, d)):
                return False, "repo_companion_reparse"
        for fn in fns:
            fp = os.path.join(dp, fn)
            if _is_reparse_or_link(fp):
                return False, "repo_companion_reparse"
            rel_f = os.path.relpath(fp, repo_comp).replace("\\", "/").lower()
            sha = _sha256_file(fp)
            if not sha:
                return False, "repo_companion_unreadable"
            repo_comp_hashes[rel_f] = sha

    if jail_abs and not same_root:
        # Check wrapper in jail_root: if present (worktree or staged), must NOT be link & MUST match repo SHA-256!
        jail_wrap = os.path.join(jail_abs, wrapper_name)
        if os.path.lexists(jail_wrap):
            if _is_reparse_or_link(jail_wrap) or not os.path.isfile(jail_wrap):
                return False, "jail_wrapper_link"
            if _sha256_file(jail_wrap) != repo_wrap_sha:
                return False, "jail_wrapper_modified"
        jail_parent = os.path.join(jail_abs, parent_rel)
        if os.path.lexists(jail_parent) and _is_reparse_or_link(jail_parent):
            return False, "jail_companion_parent_reparse"
        jail_comp = os.path.join(jail_abs, comp_rel)
        if os.path.lexists(jail_comp):
            if _is_reparse_or_link(jail_comp) or not os.path.isdir(jail_comp):
                return False, "jail_companion_link"
            for dp, dns, fns in os.walk(jail_comp, followlinks=False):
                if _is_reparse_or_link(dp):
                    return False, "jail_companion_reparse"
                for d in dns:
                    if _is_reparse_or_link(os.path.join(dp, d)):
                        return False, "jail_companion_reparse"
                for fn in fns:
                    fp = os.path.join(dp, fn)
                    if _is_reparse_or_link(fp):
                        return False, "jail_companion_reparse"
                    rel_f = os.path.relpath(fp, jail_comp).replace("\\", "/").lower()
                    exp_sha = repo_comp_hashes.get(rel_f)
                    if not exp_sha or _sha256_file(fp) != exp_sha:
                        return False, f"jail_companion_tampered:{rel_f[:40]}"
    return True, ""


def _is_reparse_or_link(path: str | Path) -> bool:
    """Detect symlinks, NTFS junctions, and any Windows FILE_ATTRIBUTE_REPARSE_POINT."""
    import stat

    p_str = str(path)
    try:
        if os.path.islink(p_str):
            return True
        isj = getattr(os.path, "isjunction", None)
        if callable(isj) and isj(p_str):
            return True
    except OSError:
        return True
    try:
        st = os.lstat(p_str)
        attrs = getattr(st, "st_file_attributes", None)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        if attrs is not None:
            if attrs & reparse_flag:
                return True
        elif os.name == "nt":
            import ctypes
            w_attrs = ctypes.windll.kernel32.GetFileAttributesW(p_str)
            if w_attrs != 0xFFFFFFFF and (w_attrs & reparse_flag):
                return True
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def _pv_is_realpath_under(path_str: str, real_root: str) -> bool:
    try:
        rp = os.path.normcase(os.path.realpath(str(path_str))).rstrip("\\/")
        rr = os.path.normcase(real_root).rstrip("\\/")
        if not rp or not rr:
            return False
        return rp == rr or rp.startswith(rr + os.sep) or rp.startswith(rr + "/")
    except OSError:
        return False


def _pv_is_inside_any_root(
    path_str: str,
    root_abs: str,
    real_root: str,
    repo_abs: str | None = None,
    real_repo: str | None = None,
) -> bool:
    norm_p = _norm_path_key(path_str)
    if _is_under_dir(norm_p, _norm_path_key(root_abs)) or _pv_is_realpath_under(path_str, real_root):
        return True
    if repo_abs and real_repo:
        if _is_under_dir(norm_p, _norm_path_key(repo_abs)) or _pv_is_realpath_under(path_str, real_repo):
            return True
    return False


def _pv_resolve_bare_exe_on_path(
    exe_low: str,
    root_abs: str,
    real_root: str,
    repo_abs: str | None = None,
    real_repo: str | None = None,
) -> str | None:
    """Resolve bare allowlisted executable strictly against absolute system PATH dirs outside jail/repo."""
    raw_path = os.environ.get("PATH", "")
    if not raw_path:
        return None
    if os.name == "nt":
        if exe_low.endswith((".exe", ".cmd")):
            cand_names = (exe_low,)
        elif exe_low == "npm":
            cand_names = ("npm.exe", "npm.cmd")
        elif exe_low == "tsc":
            cand_names = ("tsc.exe", "tsc.cmd")
        else:
            cand_names = (exe_low + ".exe",)
    else:
        cand_names = (exe_low,)

    for entry in raw_path.split(os.pathsep):
        d = entry.strip().strip('"')
        if not d or d in (".", "..") or not os.path.isabs(d):
            continue
        if _pv_is_inside_any_root(d, root_abs, real_root, repo_abs, real_repo):
            continue
        if not os.path.isdir(d):
            continue
        for cname in cand_names:
            cand = os.path.join(d, cname)
            if not os.path.isfile(cand):
                continue
            if os.name != "nt" and not os.access(cand, os.X_OK):
                continue
            cand_abs = os.path.abspath(cand)
            if _pv_is_inside_any_root(cand_abs, root_abs, real_root, repo_abs, real_repo):
                continue
            return cand_abs
    return None


def _check_pv_ancestors_in_jail(cand_abs: str, root_abs: str, real_root: str, label: str) -> tuple[bool, str]:
    norm_root = _norm_path_key(root_abs)
    if not _is_under_dir(_norm_path_key(cand_abs), norm_root):
        return False, f"path_escapes_jail:{label[:60]}"
    try:
        rel_native = os.path.relpath(cand_abs, root_abs)
    except ValueError:
        return False, f"path_cross_drive:{label[:60]}"
    if rel_native in (".", ""):
        return True, ""
    cur = root_abs
    for part in rel_native.replace("\\", "/").split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            return False, f"path_parent_traversal:{label[:60]}"
        cur = os.path.join(cur, part)
        if _is_reparse_or_link(cur):
            return False, f"path_reparse_or_link:{label[:60]}"
        if os.path.lexists(cur) and not _pv_is_realpath_under(cur, real_root):
            return False, f"path_reparse_or_link:{label[:60]}"
    if not _pv_is_realpath_under(cand_abs, real_root):
        return False, f"path_realpath_escape:{label[:60]}"
    return True, ""


def _validate_patch_verify_edit_path(raw_path: str, jail_root: str, repo_root: str = "") -> tuple[bool, str]:
    s = str(raw_path or "").strip()
    if not s or "\x00" in s or "\r" in s or "\n" in s:
        return False, "edit_invalid_path"
    if s.endswith("/") or s.endswith("\\"):
        return False, "edit_trailing_slash"
    if _has_tilde_prefix(s):
        return False, "edit_tilde_prefix"
    norm_s = s.replace("\\", "/")
    if norm_s.startswith("//"):
        return False, "edit_device_path"
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        if len(s) == 2 or s[2] not in ("\\", "/"):
            return False, "edit_drive_relative_path"
        remainder = s[2:]
    else:
        remainder = s
    if ":" in remainder:
        return False, "edit_ntfs_ads"
    segs = [seg for seg in re.split(r"[\\/]+", remainder) if seg]
    for seg in segs:
        if seg == "..":
            return False, "edit_parent_traversal"
        if seg.endswith(".") or seg.endswith(" "):
            return False, "edit_trailing_dot_or_space"
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in _PV_WIN_RESERVED:
            return False, "edit_reserved_name"
    root_abs = os.path.abspath(jail_root)
    real_root = os.path.realpath(root_abs)
    cand_abs = os.path.abspath(s) if os.path.isabs(s) else os.path.abspath(os.path.join(root_abs, s))
    if not _is_under_dir(_norm_path_key(cand_abs), _norm_path_key(root_abs)):
        return False, f"edit_outside_jail:{s[:60]}"
    try:
        rel_native = os.path.relpath(cand_abs, root_abs)
    except ValueError:
        return False, "edit_cross_drive"
    if rel_native in (".", ""):
        return False, "edit_targets_jail_root"
    ok, why = _check_pv_ancestors_in_jail(cand_abs, root_abs, real_root, s)
    if not ok:
        return False, why
    if repo_root and _norm_path_key(repo_root) != _norm_path_key(root_abs) and not os.path.lexists(cand_abs):
        repo_ok, repo_why = _validate_patch_verify_edit_path(rel_native.replace("\\", "/"), repo_root)
        if not repo_ok:
            return False, f"repo_cow_{repo_why}"
    return True, ""


def _validate_patch_verify_cmd(raw_cmd: Any, repo_root: str, jail_root: str) -> tuple[bool, str]:
    """Strict positive unclustered allowlist for mcp_ace_exec(action='patch_verify') cmd (100% parity with ace_vm)."""
    import shlex

    if raw_cmd is None:
        return True, ""
    raw_str_input: str | None = None
    if isinstance(raw_cmd, str):
        s = raw_cmd.strip()
        if not s:
            return True, ""
        if s == "dry_run":
            return True, ""
        if "\x00" in s or _PV_SHELL_META_RE.search(s):
            return False, "pv_cmd_shell_meta"
        raw_str_input = s
        try:
            tokens = shlex.split(s, posix=(os.name != "nt"))
        except ValueError:
            return False, "pv_cmd_unbalanced_quotes"
        if os.name == "nt":
            cleaned: list[str] = []
            for t in tokens:
                if len(t) >= 2 and ((t[0] == '"' and t[-1] == '"') or (t[0] == "'" and t[-1] == "'")):
                    t = t[1:-1]
                cleaned.append(t)
            tokens = cleaned
    elif isinstance(raw_cmd, (list, tuple)):
        if not raw_cmd:
            return True, ""
        tokens = [str(x) for x in raw_cmd]
    else:
        return False, "pv_cmd_invalid_type"

    if not tokens or not tokens[0].strip():
        return False, "pv_cmd_empty"

    root_abs = os.path.abspath(jail_root)
    real_root = os.path.realpath(root_abs)
    repo_abs = os.path.abspath(repo_root) if repo_root else None
    real_repo = os.path.realpath(repo_abs) if repo_abs else None
    exe_tok = tokens[0]

    if "\x00" in exe_tok or _PV_SHELL_META_RE.search(exe_tok) or any(c in exe_tok for c in _PV_BATCH_META) or ".." in exe_tok or _has_tilde_prefix(exe_tok):
        return False, "pv_cmd_bad_exe"

    resolved_exe: str | None = None
    bare_exe_low = ""
    has_sep = ("/" in exe_tok) or ("\\" in exe_tok) or (":" in exe_tok) or os.path.isabs(exe_tok)
    if has_sep:
        sys_exe = sys.executable or ""
        if not sys_exe or not os.path.isfile(exe_tok):
            return False, "pv_cmd_path_exe_rejected"
        real_tok = os.path.realpath(exe_tok)
        real_sys = os.path.realpath(sys_exe)
        if os.path.normcase(real_tok) != os.path.normcase(real_sys):
            return False, "pv_cmd_path_exe_not_sys"
        if _pv_is_inside_any_root(exe_tok, root_abs, real_root, repo_abs, real_repo) or _pv_is_inside_any_root(
            sys_exe, root_abs, real_root, repo_abs, real_repo
        ):
            return False, "pv_cmd_exe_inside_repo"
        resolved_exe = (
            os.path.abspath(sys_exe)
            if os.path.normcase(os.path.abspath(exe_tok)) == os.path.normcase(os.path.abspath(sys_exe))
            else real_sys
        )
        bare_exe_low = "python.exe"
        family = "python"
    else:
        el = exe_tok.lower()
        bare_exe_low = el
        if el in ("python", "python3", "python.exe"):
            family = "python"
        elif el in ("javac", "javac.exe"):
            family = "javac"
        elif el in ("cargo", "cargo.exe"):
            family = "cargo"
        elif el in ("go", "go.exe"):
            family = "go"
        elif el in ("npm", "npm.cmd"):
            family = "npm"
        elif el in ("tsc", "tsc.cmd", "tsc.exe"):
            family = "tsc"
        elif el in ("dotnet", "dotnet.exe"):
            family = "dotnet"
        else:
            return False, f"pv_cmd_exe_not_allowlisted:{el[:40]}"

    for tok in tokens[1:]:
        if "\x00" in tok or _PV_SHELL_META_RE.search(tok):
            return False, "pv_cmd_arg_shell_meta"
        if _has_tilde_prefix(tok) or ("=" in tok and _has_tilde_prefix(tok.split("=", 1)[1])):
            return False, "pv_cmd_tilde_arg"

    def _chk_path(val: str, orig: str) -> tuple[bool, str]:
        if not val or "\x00" in val or ".." in val or _PV_SHELL_META_RE.search(val):
            return False, f"pv_cmd_bad_path:{orig[:40]}"
        if _has_tilde_prefix(val):
            return False, f"pv_cmd_tilde_path:{orig[:40]}"
        if val.startswith(("\\\\?\\", "\\\\.\\", "//?/", "//./")):
            return False, f"pv_cmd_device_path:{orig[:40]}"
        if len(val) >= 2 and val[0].isalpha() and val[1] == ":" and (len(val) == 2 or val[2] not in ("\\", "/")):
            return False, f"pv_cmd_drive_relative:{orig[:40]}"
        rem = val[2:] if (len(val) >= 2 and val[0].isalpha() and val[1] == ":") else val
        if ":" in rem:
            return False, f"pv_cmd_ads:{orig[:40]}"
        for seg in re.split(r"[\\/]+", rem):
            if not seg:
                continue
            stem = seg.rstrip(" .").split(".", 1)[0].lower()
            if stem in _PV_WIN_RESERVED:
                return False, f"pv_cmd_win_reserved:{orig[:40]}"
        if val.startswith("\\\\") or val.startswith("//"):
            cand = os.path.abspath(val)
        elif (len(val) >= 3 and val[0].isalpha() and val[1] == ":" and val[2] in ("\\", "/")) or (
            val.startswith("/") and len(val) > 1
        ):
            cand = os.path.abspath(val)
        else:
            cand = os.path.abspath(os.path.join(root_abs, val))
        return _check_pv_ancestors_in_jail(cand, root_abs, real_root, orig)

    def _chk_dotted(mod_tok: str, orig: str) -> tuple[bool, str]:
        ok, why = _chk_path(mod_tok, orig)
        if not ok:
            return False, why
        if "/" in mod_tok or "\\" in mod_tok:
            return True, ""
        if mod_tok.startswith(".") or mod_tok.endswith("."):
            return False, f"pv_cmd_bad_dotted:{orig[:40]}"
        parts = mod_tok.split(".")
        if any(not p or p == ".." for p in parts):
            return False, f"pv_cmd_bad_dotted:{orig[:40]}"
        for k in range(1, len(parts) + 1):
            pref = parts[:k]
            for cand in (
                os.path.abspath(os.path.join(root_abs, *pref)),
                os.path.abspath(os.path.join(root_abs, *pref, "__init__.py")),
                *(os.path.abspath(os.path.join(root_abs, *pref[:-1], pref[-1] + ext)) for ext in (".py", ".pyc", ".pyd", ".so")),
            ):
                ok2, why2 = _check_pv_ancestors_in_jail(cand, root_abs, real_root, orig)
                if not ok2:
                    return False, why2
        return True, ""

    def _chk_filter(val: str, flag_tok: str, allow_spaces: bool = False) -> tuple[bool, str]:
        if not val or val.startswith("-"):
            return False, f"pv_cmd_bad_filter:{flag_tok}"
        if ".." in val or "/" in val or "\\" in val or ":" in val or any(c in val for c in _PV_BATCH_META):
            return False, f"pv_cmd_unsafe_filter:{flag_tok}"
        if not allow_spaces and any(c.isspace() for c in val):
            return False, f"pv_cmd_ws_filter:{flag_tok}"
        return True, ""

    unittest_has_explicit_target = False
    if family == "python":
        if len(tokens) < 3 or tokens[1] != "-m" or tokens[2] not in ("unittest", "pytest", "py_compile"):
            return False, "pv_cmd_python_must_use_allowlisted_module"
        py_mod = tokens[2]
        args = tokens[3:]
        if py_mod == "unittest":
            unittest_is_discover = False
            i = 0
            if i < len(args) and args[i] == "discover":
                unittest_is_discover = True
                i += 1
            while i < len(args):
                tok = args[i]
                if tok in _PV_UNITTEST_BOOL:
                    i += 1
                    continue
                if tok in _PV_UNITTEST_PATH:
                    if i + 1 >= len(args) or args[i + 1].startswith("-"):
                        return False, f"pv_cmd_missing_path:{tok}"
                    ok, why = _chk_path(args[i + 1], args[i + 1])
                    if not ok:
                        return False, why
                    i += 2
                    continue
                if tok.startswith(("--start-directory=", "--top-level-directory=")):
                    ok, why = _chk_path(tok.split("=", 1)[1], tok)
                    if not ok:
                        return False, why
                    i += 1
                    continue
                if tok in _PV_UNITTEST_PAT:
                    if i + 1 >= len(args):
                        return False, f"pv_cmd_missing_val:{tok}"
                    ok, why = _chk_filter(args[i + 1], tok)
                    if not ok:
                        return False, why
                    i += 2
                    continue
                if tok.startswith("--pattern="):
                    ok, why = _chk_filter(tok.split("=", 1)[1], "--pattern")
                    if not ok:
                        return False, why
                    i += 1
                    continue
                if tok.startswith("-"):
                    return False, f"pv_cmd_disallowed_unittest_flag:{tok[:30]}"
                ok, why = _chk_dotted(tok, tok)
                if not ok:
                    return False, why
                if not unittest_is_discover:
                    unittest_has_explicit_target = True
                i += 1
        elif py_mod == "pytest":
            i = 0
            while i < len(args):
                tok = args[i]
                if tok in _PV_PYTEST_BOOL or tok in _PV_PYTEST_TB or re.fullmatch(r"--maxfail=\d+", tok):
                    i += 1
                    continue
                if tok == "-k":
                    if i + 1 >= len(args):
                        return False, "pv_cmd_pytest_missing_k"
                    ok, why = _chk_filter(args[i + 1], "-k", allow_spaces=True)
                    if not ok:
                        return False, why
                    i += 2
                    continue
                if tok.startswith("-"):
                    return False, f"pv_cmd_disallowed_pytest_flag:{tok[:30]}"
                fpart, sep, npart = tok.partition("::")
                ok, why = _chk_dotted(fpart, tok)
                if not ok:
                    return False, why
                if sep:
                    if not npart or ".." in npart or "/" in npart or "\\" in npart:
                        return False, f"pv_cmd_bad_nodeid:{tok[:40]}"
                    for seg in npart.split("::"):
                        if not seg or not re.fullmatch(r"[A-Za-z0-9_.\[\]\-,]+", seg):
                            return False, f"pv_cmd_bad_nodeid:{tok[:40]}"
                i += 1
        elif py_mod == "py_compile":
            if not args:
                return False, "pv_cmd_py_compile_no_files"
            for tok in args:
                if tok.startswith("-") or not tok.lower().endswith(".py"):
                    return False, f"pv_cmd_py_compile_bad_arg:{tok[:40]}"
                ok, why = _chk_path(tok, tok)
                if not ok:
                    return False, why
    elif family == "javac":
        args = tokens[1:]
        if any(t.startswith("@") for t in args):
            return False, "pv_cmd_javac_argfile_blocked"
        has_proc_none = False
        java_cnt = 0
        i = 0
        while i < len(args):
            tok = args[i]
            if tok.startswith("@"):
                return False, "pv_cmd_javac_argfile_blocked"
            if tok == "-proc:none":
                has_proc_none = True
                i += 1
                continue
            if tok == "--release":
                if i + 1 >= len(args) or not re.fullmatch(r"\d+", args[i + 1]):
                    return False, "pv_cmd_javac_bad_release"
                i += 2
                continue
            if tok.startswith("--release="):
                if not re.fullmatch(r"\d+", tok.split("=", 1)[1]):
                    return False, "pv_cmd_javac_bad_release"
                i += 1
                continue
            if tok == "-d":
                if i + 1 >= len(args) or args[i + 1].startswith("-"):
                    return False, "pv_cmd_javac_bad_d"
                ok, why = _chk_path(args[i + 1], args[i + 1])
                if not ok:
                    return False, why
                i += 2
                continue
            if tok.startswith("-") or not tok.lower().endswith(".java"):
                return False, f"pv_cmd_javac_bad_arg:{tok[:40]}"
            ok, why = _chk_path(tok, tok)
            if not ok:
                return False, why
            java_cnt += 1
            i += 1
        if not has_proc_none or java_cnt == 0:
            return False, "pv_cmd_javac_requires_proc_none_and_files"
    elif family == "cargo":
        if len(tokens) < 2 or tokens[1] not in ("check", "test", "clippy"):
            return False, "pv_cmd_cargo_must_be_check_test_or_clippy"
        cargo_sub = tokens[1]
        c_args = tokens[2:]
        seen_dd = False
        i = 0
        while i < len(c_args):
            tok = c_args[i]
            if ".." in tok or tok.startswith("@") or tok.startswith("/"):
                return False, f"pv_cmd_cargo_bad_arg:{tok[:40]}"
            is_drive_rel = len(tok) >= 2 and tok[0].isalpha() and tok[1] == ":" and (len(tok) == 2 or tok[2] != ":")
            if not seen_dd:
                if tok == "--":
                    seen_dd = True
                    i += 1
                    continue
                if cargo_sub == "clippy":
                    if tok in _PV_CARGO_CLIPPY_FLAGS:
                        i += 1
                        continue
                    if tok in ("-p", "--package"):
                        if i + 1 >= len(c_args) or ".." in c_args[i + 1] or not _PV_CARGO_PKG_RE.fullmatch(c_args[i + 1]):
                            return False, "pv_cmd_cargo_clippy_bad_package"
                        i += 2
                        continue
                    if tok.startswith("--package="):
                        val = tok.split("=", 1)[1]
                        if not val or ".." in val or not _PV_CARGO_PKG_RE.fullmatch(val):
                            return False, "pv_cmd_cargo_clippy_bad_package"
                        i += 1
                        continue
                    if tok == "--features":
                        if i + 1 >= len(c_args) or ".." in c_args[i + 1] or not _PV_CARGO_FEAT_RE.fullmatch(c_args[i + 1]):
                            return False, "pv_cmd_cargo_clippy_bad_features"
                        i += 2
                        continue
                    if tok.startswith("--features="):
                        val = tok.split("=", 1)[1]
                        if not val or ".." in val or not _PV_CARGO_FEAT_RE.fullmatch(val):
                            return False, "pv_cmd_cargo_clippy_bad_features"
                        i += 1
                        continue
                    if tok == "--message-format":
                        if i + 1 >= len(c_args) or c_args[i + 1] not in _PV_CARGO_MSG_FORMATS:
                            return False, "pv_cmd_cargo_clippy_bad_msg_format"
                        i += 2
                        continue
                    return False, f"pv_cmd_cargo_clippy_bad_arg:{tok[:40]}"
                else:
                    if tok in _PV_CARGO_FLAGS:
                        i += 1
                        continue
                    if tok.startswith("-") or not _PV_CARGO_NAME_RE.fullmatch(tok) or is_drive_rel:
                        return False, f"pv_cmd_cargo_bad_arg:{tok[:40]}"
                    i += 1
            else:
                if cargo_sub == "clippy":
                    if tok in ("-D", "-W", "-A", "-F"):
                        if i + 1 >= len(c_args):
                            return False, f"pv_cmd_cargo_clippy_missing_lint:{tok}"
                        lval = c_args[i + 1]
                        l_drive = len(lval) >= 2 and lval[0].isalpha() and lval[1] == ":" and (len(lval) == 2 or lval[2] != ":")
                        if ".." in lval or l_drive or not _PV_CARGO_LINT_RE.fullmatch(lval):
                            return False, f"pv_cmd_cargo_clippy_bad_lint:{lval[:40]}"
                        i += 2
                        continue
                    return False, f"pv_cmd_cargo_clippy_bad_post_dd:{tok[:40]}"
                else:
                    if tok.startswith("-") or not _PV_CARGO_NAME_RE.fullmatch(tok) or is_drive_rel:
                        return False, f"pv_cmd_cargo_bad_post_dd:{tok[:40]}"
                    i += 1
    elif family == "go":
        if len(tokens) < 2 or tokens[1] not in ("test", "vet"):
            return False, "pv_cmd_go_must_be_test_or_vet"
        go_sub = tokens[1]
        args = tokens[2:]
        i = 0
        while i < len(args):
            tok = args[i]
            if tok.startswith("@"):
                return False, f"pv_cmd_go_argfile_blocked:{tok[:30]}"
            if go_sub == "vet":
                if tok in _PV_GO_VET_BOOL:
                    i += 1
                    continue
                if tok == "-tags":
                    if i + 1 >= len(args) or ".." in args[i + 1] or not _PV_GO_TAGS_RE.fullmatch(args[i + 1]):
                        return False, "pv_cmd_go_vet_bad_tags"
                    i += 2
                    continue
                if tok.startswith("-tags="):
                    val = tok.split("=", 1)[1]
                    if not val or ".." in val or not _PV_GO_TAGS_RE.fullmatch(val):
                        return False, "pv_cmd_go_vet_bad_tags"
                    i += 1
                    continue
                if tok.startswith("-"):
                    return False, f"pv_cmd_go_vet_disallowed_flag:{tok[:30]}"
            else:
                if tok in _PV_GO_BOOL:
                    i += 1
                    continue
                if tok == "-run":
                    if i + 1 >= len(args):
                        return False, "pv_cmd_go_missing_run"
                    ok, why = _chk_filter(args[i + 1], "-run")
                    if not ok:
                        return False, why
                    i += 2
                    continue
                if tok.startswith("-run="):
                    ok, why = _chk_filter(tok.split("=", 1)[1], "-run")
                    if not ok:
                        return False, why
                    i += 1
                    continue
                if tok == "-count":
                    if i + 1 >= len(args) or not re.fullmatch(r"\d+", args[i + 1]):
                        return False, "pv_cmd_go_bad_count"
                    i += 2
                    continue
                if tok.startswith("-count="):
                    if not re.fullmatch(r"\d+", tok.split("=", 1)[1]):
                        return False, "pv_cmd_go_bad_count"
                    i += 1
                    continue
                if tok == "-timeout":
                    if i + 1 >= len(args) or not _PV_GO_TIMEOUT_RE.fullmatch(args[i + 1]):
                        return False, "pv_cmd_go_bad_timeout"
                    i += 2
                    continue
                if tok.startswith("-timeout="):
                    if not _PV_GO_TIMEOUT_RE.fullmatch(tok.split("=", 1)[1]):
                        return False, "pv_cmd_go_bad_timeout"
                    i += 1
                    continue
                if tok.startswith("-"):
                    return False, f"pv_cmd_go_disallowed_flag:{tok[:30]}"
            if tok in ("./...", "."):
                i += 1
                continue
            if tok.startswith("./") and tok.endswith("/..."):
                sub = tok[2:-4]
                if not sub or ".." in sub:
                    return False, f"pv_cmd_go_bad_pkg:{tok[:40]}"
                ok, why = _chk_path(sub, tok)
                if not ok:
                    return False, why
                i += 1
                continue
            if tok.startswith("/"):
                return False, f"pv_cmd_go_slash_blocked:{tok[:30]}"
            ok, why = _chk_path(tok, tok)
            if not ok:
                return False, why
            i += 1
    elif family == "npm":
        if (raw_str_input and any(c in raw_str_input for c in _PV_BATCH_META)) or any(
            any(c in t for c in _PV_BATCH_META) for t in tokens
        ):
            return False, "pv_cmd_npm_batch_meta"
        if not ((len(tokens) == 2 and tokens[1] == "test") or (len(tokens) == 3 and tokens[1] == "run" and _PV_NPM_SCRIPT_RE.fullmatch(tokens[2]))):
            return False, "pv_cmd_npm_invalid"
    elif family == "tsc":
        if (raw_str_input and any(c in raw_str_input for c in _PV_BATCH_META)) or any(
            any(c in t for c in _PV_BATCH_META) for t in tokens
        ):
            return False, "pv_cmd_tsc_batch_meta"
        args = tokens[1:]
        has_no_emit = False
        i = 0
        while i < len(args):
            tok = args[i]
            if tok.startswith("@") or tok.startswith("/"):
                return False, f"pv_cmd_tsc_forbidden_prefix:{tok[:30]}"
            if tok in _PV_TSC_BOOL:
                if tok == "--noEmit":
                    has_no_emit = True
                i += 1
                continue
            if tok in ("-p", "--project"):
                if i + 1 >= len(args) or args[i + 1].startswith(("-", "@", "/")):
                    return False, "pv_cmd_tsc_bad_project"
                pval = args[i + 1]
                ok, why = _chk_path(pval, pval)
                if not ok:
                    return False, why
                if not pval.lower().endswith(".json"):
                    return False, "pv_cmd_tsc_project_must_be_json"
                i += 2
                continue
            if tok.startswith("--project="):
                pval = tok.split("=", 1)[1]
                if not pval or pval.startswith(("-", "@", "/")):
                    return False, "pv_cmd_tsc_bad_project"
                ok, why = _chk_path(pval, tok)
                if not ok:
                    return False, why
                if not pval.lower().endswith(".json"):
                    return False, "pv_cmd_tsc_project_must_be_json"
                i += 1
                continue
            return False, f"pv_cmd_tsc_disallowed_arg:{tok[:35]}"
        if not has_no_emit:
            return False, "pv_cmd_tsc_requires_noEmit"
    elif family == "dotnet":
        if len(tokens) < 3 or tokens[1] not in ("test", "build"):
            return False, "pv_cmd_dotnet_must_be_test_or_build"
        args = tokens[2:]
        has_no_restore = False
        target_cnt = 0
        i = 0
        while i < len(args):
            tok = args[i]
            if tok.startswith("@") or tok.startswith("/") or any(c in tok for c in _PV_BATCH_META):
                return False, f"pv_cmd_dotnet_forbidden_arg:{tok[:30]}"
            if tok in _PV_DOTNET_BOOL:
                if tok == "--no-restore":
                    has_no_restore = True
                i += 1
                continue
            if tok in ("-c", "--configuration"):
                if i + 1 >= len(args) or args[i + 1] not in _PV_DOTNET_CONFIGS:
                    return False, "pv_cmd_dotnet_bad_config"
                i += 2
                continue
            if tok.startswith("--configuration="):
                if tok.split("=", 1)[1] not in _PV_DOTNET_CONFIGS:
                    return False, "pv_cmd_dotnet_bad_config"
                i += 1
                continue
            if tok in ("-v", "--verbosity"):
                if i + 1 >= len(args) or args[i + 1] not in _PV_DOTNET_VERBOSITY:
                    return False, "pv_cmd_dotnet_bad_verbosity"
                i += 2
                continue
            if tok.startswith("--verbosity="):
                if tok.split("=", 1)[1] not in _PV_DOTNET_VERBOSITY:
                    return False, "pv_cmd_dotnet_bad_verbosity"
                i += 1
                continue
            if tok == "--filter":
                if i + 1 >= len(args):
                    return False, "pv_cmd_dotnet_missing_filter"
                fval = args[i + 1]
                if (
                    not fval
                    or fval.startswith(("-", "@", "/"))
                    or ".." in fval
                    or "/" in fval
                    or "\\" in fval
                    or any(c in fval for c in _PV_BATCH_META)
                    or not _PV_DOTNET_FILTER_RE.fullmatch(fval)
                ):
                    return False, "pv_cmd_dotnet_bad_filter"
                i += 2
                continue
            if tok.startswith("--filter="):
                fval = tok.split("=", 1)[1]
                if (
                    not fval
                    or fval.startswith(("-", "@", "/"))
                    or ".." in fval
                    or "/" in fval
                    or "\\" in fval
                    or any(c in fval for c in _PV_BATCH_META)
                    or not _PV_DOTNET_FILTER_RE.fullmatch(fval)
                ):
                    return False, "pv_cmd_dotnet_bad_filter"
                i += 1
                continue
            if tok.startswith("-"):
                return False, f"pv_cmd_dotnet_disallowed_flag:{tok[:30]}"
            if not tok.lower().endswith((".csproj", ".sln")) or target_cnt >= 1:
                return False, f"pv_cmd_dotnet_bad_target:{tok[:40]}"
            ok, why = _chk_path(tok, tok)
            if not ok:
                return False, why
            target_cnt += 1
            i += 1
        if not has_no_restore:
            return False, "pv_cmd_dotnet_requires_no_restore"

    def _scan_no_reparse_subtree(scan_root: str) -> tuple[bool, str]:
        sr_abs = os.path.abspath(scan_root)
        if _is_reparse_or_link(sr_abs):
            return False, "pv_cmd_reparse_root"
        if not os.path.isdir(sr_abs):
            return True, ""
        stack = [sr_abs]
        seen = 0
        while stack:
            cur_d = stack.pop()
            try:
                with os.scandir(cur_d) as it:
                    for ent in it:
                        seen += 1
                        if seen > 25000:
                            return True, ""
                        if _is_reparse_or_link(ent.path):
                            return False, f"pv_cmd_reparse_in_subtree:{ent.name[:40]}"
                        if ent.is_dir(follow_symlinks=False) and ent.name != ".git":
                            stack.append(ent.path)
            except OSError:
                continue
        return True, ""

    # P0-A-5D: Recursive discovery commands MUST fail closed if ANY symlink/NTFS junction exists in walked subtree
    needs_scan = False
    if family == "python" and len(tokens) >= 3:
        if tokens[2] == "pytest":
            needs_scan = True
        elif tokens[2] == "unittest":
            u_args = tokens[3:]
            if not u_args or "discover" in u_args or not unittest_has_explicit_target:
                needs_scan = True
    elif family in ("go", "cargo", "npm", "tsc", "dotnet"):
        needs_scan = True
    if needs_scan:
        ok_sc, why_sc = _scan_no_reparse_subtree(root_abs)
        if not ok_sc:
            return False, why_sc

    # 4C-3 parity: bare allowlisted executable MUST resolve strictly on system PATH outside jail/repo
    if resolved_exe is None:
        resolved_exe = _pv_resolve_bare_exe_on_path(bare_exe_low, root_abs, real_root, repo_abs, real_repo)
        if resolved_exe is None:
            return False, f"pv_cmd_exe_not_on_system_path:{exe_tok[:40]}"
    if _pv_is_inside_any_root(resolved_exe, root_abs, real_root, repo_abs, real_repo):
        return False, f"pv_cmd_exe_inside_repo:{resolved_exe[:40]}"

    return True, ""


def _read_transcript_full_cliff_tail(
    cid: str,
    transcript_path: str = "",
    max_tail_bytes: int = _TRANSCRIPT_FULL_TAIL_BYTES,
) -> dict[str, Any]:
    """Read tail of `transcript_full.jsonl` (fallback to `transcript.jsonl` ONLY if absent) with tool-bloat attribution."""
    tp = _find_transcript_path(cid, transcript_path, full=True)
    if tp is None:
        tp = _find_transcript_path(cid, transcript_path, full=False)
    empty = {
        "found_pr": False,
        "last_pr_step": -1,
        "last_pt": 0,
        "last_out_tok": 0,
        "last_cp": -1,
        "pending_tool_bytes": 0,
        "pr_tool_calls": [],
        "largest_tool_name": "",
        "largest_tool_bytes": 0,
        "source_file": "",
    }
    if tp is None:
        return empty
    try:
        sz = tp.stat().st_size
        if sz <= 0:
            return empty
        read_len = min(sz, max_tail_bytes)
        with open(tp, "rb") as fh:
            fh.seek(sz - read_len, os.SEEK_SET)
            chunk = fh.read(read_len)
        if sz > max_tail_bytes:
            nl = chunk.find(b"\n")
            if nl != -1:
                chunk = chunk[nl + 1:]
        entries: list[dict[str, Any]] = []
        for raw_ln in chunk.splitlines():
            s = raw_ln.strip()
            if not s or not s.startswith(b"{"):
                continue
            try:
                obj = json.loads(s.decode("utf-8", errors="replace"))
            except Exception:
                continue
            if isinstance(obj, dict):
                entries.append(obj)
        last_cp = -1
        last_pr_step = -1
        last_pt = 0
        last_out_tok = 0
        found_pr = False
        pr_tool_calls: list[dict[str, Any]] = []
        for obj in reversed(entries):
            st_type = str(obj.get("type") or "")
            sidx = int(obj["step_index"]) if "step_index" in obj and obj["step_index"] is not None else -1
            if st_type == "CHECKPOINT" and last_cp < 0:
                last_cp = sidx
            elif st_type == "PLANNER_RESPONSE" and not found_pr and obj.get("input_tokens") is not None:
                last_pt = int(obj.get("input_tokens") or 0) + int(obj.get("cache_read_tokens") or 0)
                last_out_tok = int(obj.get("output_tokens") or 0)
                last_pr_step = sidx
                raw_tcs = obj.get("tool_calls")
                if isinstance(raw_tcs, list):
                    pr_tool_calls = [tc for tc in raw_tcs if isinstance(tc, dict)]
                found_pr = True
        pending_tool_bytes = 0
        largest_tool_name = ""
        largest_tool_bytes = 0
        if found_pr:
            post_idx = 0
            for obj in entries:
                sidx = int(obj["step_index"]) if "step_index" in obj and obj["step_index"] is not None else -1
                if sidx <= last_pr_step:
                    continue
                st_type = str(obj.get("type") or "")
                if st_type in ("PLANNER_RESPONSE", "CHECKPOINT", "EPHEMERAL_MESSAGE", "SYSTEM_MESSAGE", "USER_INPUT"):
                    continue
                content = obj.get("content")
                if isinstance(content, str):
                    item_b = len(content.encode("utf-8", errors="replace"))
                else:
                    item_b = len(json.dumps(obj, ensure_ascii=False).encode("utf-8", errors="replace"))
                pending_tool_bytes += item_b
                tnm = str(obj.get("tool_name") or obj.get("name") or "").strip()
                if not tnm:
                    if post_idx < len(pr_tool_calls):
                        tnm = str(pr_tool_calls[post_idx].get("name") or st_type)
                    else:
                        tnm = st_type
                post_idx += 1
                if item_b > largest_tool_bytes:
                    largest_tool_bytes = item_b
                    largest_tool_name = tnm
        return {
            "found_pr": found_pr,
            "last_pr_step": last_pr_step,
            "last_pt": last_pt,
            "last_out_tok": last_out_tok,
            "last_cp": last_cp,
            "pending_tool_bytes": pending_tool_bytes,
            "pr_tool_calls": pr_tool_calls,
            "largest_tool_name": largest_tool_name,
            "largest_tool_bytes": largest_tool_bytes,
            "source_file": tp.name,
        }
    except Exception:
        return empty


_PROGRESS_DELIVERY_TOOLS = frozenset({
    "edit_file", "write_file", "send_message", "post_message", "finish", "ask_question",
})
_EXPLORATORY_STREAK_TOOLS = frozenset({
    "read_file", "run_command", "search_web",
    "mcp_ace_read", "mcp_ace_grep", "mcp_ace_graph", "mcp_ace_media", "mcp_ace_exec", "mcp_ace_vm",
    "grep_search", "find_by_name", "list_dir", "view_file",
})


def _classify_turn_tool_calls(pr_tool_calls: list[dict[str, Any]] | None) -> tuple[bool, bool]:
    """Return (any_progress, any_explore) from PLANNER_RESPONSE.tool_calls (1:1 parity with C++20)."""
    any_progress = False
    any_explore = False
    for tc in (pr_tool_calls or []):
        name = str(tc.get("name") or "")
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        if name in _PROGRESS_DELIVERY_TOOLS:
            any_progress = True
        elif name == "mcp_ace_exec" and str(args.get("action") or "") == "patch_verify":
            any_progress = True
        elif name == "mcp_ace_vm" and str(args.get("mode") or "") == "patch":
            any_progress = True
        elif name == "mcp_ace_memory" and str(args.get("action") or "") in ("pack_handoff", "save", "write"):
            any_progress = True
        elif name in _EXPLORATORY_STREAK_TOOLS:
            any_explore = True
    return any_progress, any_explore


def _evaluate_predictive_cliff(
    con: sqlite3.Connection,
    cid: str,
    st: dict[str, Any],
    pr_step: int,
    last_pt: int,
    last_out_tok: int,
    pending_tool_bytes: int,
    effective_cp: int,
    direct_floor: int = 175000,
    pr_tool_calls: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Adaptive EWMA Predictive Pre-Cliff + Exploratory Streak Guard (1:1 parity with C++20 WAL v10)."""
    last_pr_step_db = int(st.get("last_pr_step", -1))
    last_pt_db = int(st.get("last_pt", 0))
    d1 = float(st.get("delta_1", 0.0))
    d2 = float(st.get("delta_2", 0.0))
    d3 = float(st.get("delta_3", 0.0))
    alert_lvl = int(st.get("cliff_alert_level", 0))
    alert_cp = int(st.get("cliff_alert_cp", -2))
    raw_bpt = float(st.get("bpt_ema", 3.1) or 3.1)
    bpt_ema = max(2.4, min(4.2, raw_bpt if raw_bpt > 0.1 else 3.1))
    prev_pending_db = int(st.get("prev_pending_bytes", 0))
    exp_streak = int(st.get("exploratory_streak", 0))

    def _save(
        lps: int, lpt: int, nd1: float, nd2: float, nd3: float, alvl: int, acp: int,
        nbpt: float, npend: int, nstreak: int, nest_turns: int = -1, nvel: int = 0,
    ) -> None:
        con.execute(
            "UPDATE conv_state SET last_pr_step = ?, last_pt = ?, delta_1 = ?, delta_2 = ?, delta_3 = ?, "
            "cliff_alert_level = ?, cliff_alert_cp = ?, bpt_ema = ?, prev_pending_bytes = ?, "
            "exploratory_streak = ?, est_turns_to_200k = ?, last_velocity = ?, updated_at = ? WHERE cid = ?",
            (lps, lpt, nd1, nd2, nd3, alvl, acp, nbpt, npend, nstreak, nest_turns, nvel, int(time.time()), cid),
        )
        st["last_pr_step"] = lps
        st["last_pt"] = lpt
        st["delta_1"] = nd1
        st["delta_2"] = nd2
        st["delta_3"] = nd3
        st["cliff_alert_level"] = alvl
        st["cliff_alert_cp"] = acp
        st["bpt_ema"] = nbpt
        st["prev_pending_bytes"] = npend
        st["exploratory_streak"] = nstreak
        st["est_turns_to_200k"] = nest_turns
        st["last_velocity"] = nvel

    compaction_reset = False
    if alert_cp == -2:
        alert_cp = effective_cp
    elif effective_cp > alert_cp:
        last_pr_step_db = -1
        last_pt_db = 0
        d1 = d2 = d3 = 0.0
        alert_lvl = 0
        alert_cp = effective_cp
        prev_pending_db = 0
        exp_streak = 0
        compaction_reset = True

    # Guardrail #2: Post-CHECKPOINT / pre-new-PR compaction window -> reset & ZERO false cliff alert!
    if effective_cp >= 0 and pr_step <= effective_cp:
        _save(-1, 0, 0.0, 0.0, 0.0, 0, effective_cp, bpt_ema, 0, 0, -1, 0)
        return {
            "alert": False,
            "level": 0,
            "reason": "post_checkpoint_pre_pr_reset",
            "effective_pt": 0,
            "velocity": 0,
            "est_turns_to_200k": -1,
            "projected_next": 0,
            "bpt_ema": bpt_ema,
            "exploratory_streak": 0,
            "is_new_pr_step": False,
            "compaction_reset": True,
        }

    # Deduplicate repeated PreInvocation calls on identical pr_step
    if pr_step >= 0 and pr_step == last_pr_step_db:
        effective_pt = int(round(last_pt + last_out_tok + (pending_tool_bytes / bpt_ema)))
        if compaction_reset:
            _save(last_pr_step_db, last_pt_db, d1, d2, d3, alert_lvl, alert_cp, bpt_ema, prev_pending_db, exp_streak, -1, 0)
        return {
            "alert": False,
            "level": 0,
            "reason": "same_pr_step_dedup",
            "effective_pt": effective_pt,
            "velocity": int(st.get("last_velocity", 0) or 0),
            "est_turns_to_200k": int(st.get("est_turns_to_200k", -1) if st.get("est_turns_to_200k") is not None else -1),
            "projected_next": effective_pt + 15000,
            "bpt_ema": bpt_ema,
            "exploratory_streak": exp_streak,
            "is_new_pr_step": False,
            "compaction_reset": compaction_reset,
        }

    if last_pt_db > 0 and last_pt > last_pt_db:
        actual_delta = last_pt - last_pt_db
        if prev_pending_db >= 8192 and actual_delta > 0:
            sample_bpt = max(2.4, min(4.2, float(prev_pending_db) / float(actual_delta)))
            bpt_ema = max(2.4, min(4.2, 0.35 * sample_bpt + 0.65 * bpt_ema))
        d1, d2, d3 = d2, d3, float(actual_delta)

    any_progress, any_explore = _classify_turn_tool_calls(pr_tool_calls)
    if any_progress:
        exp_streak = 0
    elif any_explore:
        exp_streak += 1

    effective_pt = int(round(last_pt + last_out_tok + (pending_tool_bytes / bpt_ema)))
    new_last_pt = int(last_pt)
    new_last_pr_step = int(pr_step) if pr_step >= 0 else last_pr_step_db

    prev_deltas = [x for x in (d1, d2, d3) if x > 0.0]
    cur_delta = max(0.0, float(effective_pt - last_pt))
    if prev_deltas or cur_delta > 0.0:
        prev_mean = (sum(prev_deltas) / len(prev_deltas)) if prev_deltas else cur_delta
        ewma_vel = 0.6 * cur_delta + 0.4 * prev_mean
        prev_d = d3 if d3 > 0.0 else prev_mean
        accel = max(0.0, cur_delta - prev_d) * 0.5
        velocity = int(round(max(ewma_vel + accel, cur_delta)))
    else:
        velocity = 0
    projected_next = effective_pt + velocity + 15000
    if effective_pt >= 200000:
        est_turns_to_200k = 0
    elif velocity > 0:
        est_turns_to_200k = max(0, (200000 - effective_pt) // velocity)
    else:
        est_turns_to_200k = -1

    alert = False
    reason = ""
    # Direct single-shot jump to L2 at >=188k (eliminates adjacent L1+L2 double-fire!)
    if alert_lvl < 2 and effective_pt >= 188000:
        alert_lvl = 2
        alert = True
        reason = f"direct_l2: effective_pt={effective_pt:,} >= 188,000"
    elif alert_lvl == 0:
        if direct_floor > 0 and effective_pt >= direct_floor:
            alert_lvl = 1
            alert = True
            reason = f"effective_pt={effective_pt:,} >= {direct_floor:,}"
        elif effective_pt >= 145000 and projected_next >= 195000 and velocity >= 18000:
            alert_lvl = 1
            alert = True
            reason = f"early_l1: effective_pt={effective_pt:,} + vel={velocity:,} + 15k -> proj={projected_next:,} >= 195,000"

    _save(
        new_last_pr_step, new_last_pt, d1, d2, d3, alert_lvl, alert_cp,
        bpt_ema, int(pending_tool_bytes), exp_streak, est_turns_to_200k, velocity,
    )
    return {
        "alert": alert,
        "level": alert_lvl if alert else 0,
        "reason": reason,
        "effective_pt": effective_pt,
        "velocity": velocity,
        "est_turns_to_200k": est_turns_to_200k,
        "projected_next": projected_next,
        "bpt_ema": bpt_ema,
        "exploratory_streak": exp_streak,
        "is_new_pr_step": True,
        "compaction_reset": compaction_reset,
    }


def _peek_wait_pending_edit_diags(cid: str, max_wait_ms: int = 45) -> None:
    """Wait briefly (read-only, zero write lock!) ONLY if a fresh (<3s) pending edit diag exists for cid."""
    if not cid or not STATE_DB.exists():
        return
    try:
        deadline = time.monotonic() + (max_wait_ms / 1000.0)
        while True:
            con = sqlite3.connect(f"file:{STATE_DB}?mode=ro", uri=True, timeout=0.2)
            try:
                rows = con.execute(
                    "SELECT mutated_at_ns FROM pending_edit_diags WHERE cid = ? AND status = 'pending'",
                    (cid,),
                ).fetchall()
            except sqlite3.OperationalError:
                return
            finally:
                con.close()
            if not rows:
                return
            now_ns = time.time_ns()
            if not any((now_ns - int(r[0])) < 3_000_000_000 for r in rows):
                return
            if time.monotonic() >= deadline:
                return
            time.sleep(0.01)
    except Exception:
        return


def _consume_pending_edit_diags(con: sqlite3.Connection, cid: str) -> str:
    """Consume ready pending_edit_diags rows by exact (cid, norm_path, mutated_at_ns) + 30s zombie GC."""
    if not cid:
        return ""
    try:
        stale_cutoff_ns = time.time_ns() - 30_000_000_000
        con.execute(
            "DELETE FROM pending_edit_diags WHERE cid = ? AND status = 'pending' AND mutated_at_ns < ?",
            (cid, stale_cutoff_ns),
        )
        rows = con.execute(
            "SELECT norm_path, mutated_at_ns, status, diag_text "
            "FROM pending_edit_diags WHERE cid = ? AND status IN ('error', 'clean')",
            (cid,),
        ).fetchall()
    except sqlite3.OperationalError:
        return ""
    if not rows:
        return ""
    errors: list[str] = []
    for np_str, m_ns, status, dtext in rows:
        con.execute(
            "DELETE FROM pending_edit_diags WHERE cid = ? AND norm_path = ? AND mutated_at_ns = ?",
            (cid, np_str, int(m_ns)),
        )
        if status == "error" and str(dtext or "").strip():
            errors.append(f"{os.path.basename(str(np_str))}: {str(dtext).strip()}")
    if not errors:
        return ""
    body = " | ".join(errors)
    return f"[ACE Async Edit Syntax Diagnostic]: {body}"[:1400]


_DIAG_TS_EXT_TO_LANG: dict[str, str] = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".jsx": "tsx",
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "cpp",
    ".hpp": "cpp",
    ".rs": "rust",
    ".go": "go",
    ".java": "java",
    ".cs": "c_sharp",
    ".kt": "kotlin",
    ".lua": "lua",
    ".glsl": "glsl",
    ".vert": "glsl",
    ".frag": "glsl",
    ".comp": "glsl",
    ".vsh": "glsl",
    ".fsh": "glsl",
}

_DIAG_TS_LANG_SPECS: dict[str, tuple[str, str]] = {
    "java": ("tree_sitter_java", "language"),
    "python": ("tree_sitter_python", "language"),
    "c": ("tree_sitter_c", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
    "c_sharp": ("tree_sitter_c_sharp", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "javascript": ("tree_sitter_javascript", "language"),
    "glsl": ("tree_sitter_glsl", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
    "rust": ("tree_sitter_rust", "language"),
    "go": ("tree_sitter_go", "language"),
    "lua": ("tree_sitter_lua", "language"),
    "json": ("tree_sitter_json", "language"),
}

_PREPROC_SHIELD_EXTS = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".glsl", ".vert", ".frag", ".comp", ".vsh", ".fsh",
})


def _load_diag_ts_parser(lang: str) -> Any | None:
    """Load offline bundled Tree-sitter parser (via ace_common OR standalone vendor_py312 fallback)."""
    scripts_dir = Path(__file__).resolve().parent
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    try:
        import ace_common  # type: ignore[import-not-found]
        parser = ace_common.get_ts_parser(lang)
        if parser is not None:
            return parser
    except Exception:
        pass

    # Standalone fallback (works even in hermetic temp dirs without ace_common.py)
    py_tag = f"vendor_py{sys.version_info.major}{sys.version_info.minor}"
    cand_dirs: list[Path] = []
    env_v = os.environ.get("ACE_VENDOR_DIR", "").strip()
    if env_v:
        cand_dirs.append(Path(env_v))
    cand_dirs.extend([
        scripts_dir / py_tag,
        scripts_dir / "vendor_py312",
        scripts_dir.parent.parent / "build" / "prebuilt" / py_tag,
        scripts_dir.parent.parent / "build" / "prebuilt" / "vendor_py312",
    ])
    for d in cand_dirs:
        if d.is_dir() and str(d) not in sys.path:
            sys.path.insert(0, str(d))
    spec = _DIAG_TS_LANG_SPECS.get(lang)
    if not spec:
        return None
    try:
        import importlib
        ts_mod = importlib.import_module("tree_sitter")
        gmod = importlib.import_module(spec[0])
        lfn = getattr(gmod, spec[1])
        return ts_mod.Parser(ts_mod.Language(lfn()))
    except Exception:
        return None


def _check_treesitter_syntax(raw_bytes: bytes, ext: str, lang: str) -> tuple[str, str]:
    """Offline bundled Tree-sitter AST ERROR/MISSING check with C/C++/GLSL preprocessor macro FP shield."""
    parser = _load_diag_ts_parser(lang)
    if parser is None:
        return "clean", ""
    tree = parser.parse(raw_bytes)
    root = tree.root_node
    if not getattr(root, "has_error", False):
        return "clean", ""

    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    is_preproc_lang = ext in _PREPROC_SHIELD_EXTS

    def _has_preproc_ancestor_or_child(node: Any) -> bool:
        cur = node.parent
        while cur is not None:
            if str(cur.type).startswith("preproc_"):
                return True
            cur = cur.parent
        for ch in getattr(node, "children", ()):
            if str(ch.type).startswith("preproc_"):
                return True
        return False

    def _is_preproc_macro_fp(node: Any) -> bool:
        if not is_preproc_lang:
            return False
        if _has_preproc_ancestor_or_child(node):
            return True
        row_i = int(node.start_point[0])
        if 0 <= row_i < len(lines):
            ln_s = lines[row_i].lstrip()
            if ln_s.startswith("#"):
                return True
            if row_i > 0 and lines[row_i - 1].rstrip().endswith("\\"):
                return True
        # Check if error sits directly inside an #if/#ifdef/#else/#endif conditional block splitting syntax
        if row_i >= 0 and row_i < len(lines):
            lo = max(0, row_i - 3)
            hi = min(len(lines), row_i + 4)
            near_preproc = any(
                lines[k].lstrip().startswith(("#if", "#else", "#elif", "#endif", "#define", "#include"))
                for k in range(lo, hi)
            )
            if near_preproc:
                ntxt = raw_bytes[node.start_byte:min(node.end_byte, node.start_byte + 120)].decode("utf-8", errors="replace")
                if "#" in ntxt or node.is_missing:
                    # Only suppress missing/split-block noise when adjacent to conditional directives,
                    # NOT genuine missing semicolons/parens on ordinary statements far from #if!
                    if any(
                        lines[k].lstrip().startswith(("#ifdef", "#ifndef", "#if ", "#if(", "#else", "#elif", "#endif"))
                        for k in range(lo, hi)
                    ):
                        return True
                # Macro call/declaration attribute e.g. API_EXPORT void foo() or LAYOUT_MACRO(...)
                if re.search(r"\b[A-Z][A-Z0-9_]{2,}\b", lines[row_i]) and not any(
                    ch in lines[row_i] for ch in (";;;", "{{", "}}")
                ):
                    if "#" in "\n".join(lines[:row_i + 1]):
                        return True
        return False

    hits: list[str] = []
    seen_rows: set[int] = set()
    stack = [root]
    visited = 0
    while stack and len(hits) < 3 and visited < 50000:
        node = stack.pop()
        visited += 1
        if not getattr(node, "has_error", False) and not getattr(node, "is_missing", False):
            continue
        is_err = (node.type == "ERROR") or bool(getattr(node, "is_missing", False))
        if is_err:
            if _is_preproc_macro_fp(node):
                continue
            r0 = int(node.start_point[0])
            c0 = int(node.start_point[1]) + 1
            if r0 in seen_rows:
                continue
            seen_rows.add(r0)
            src_snip = lines[r0].strip()[:80] if 0 <= r0 < len(lines) else ""
            kind = f"missing {node.type}" if getattr(node, "is_missing", False) else "syntax error"
            hits.append(f"SyntaxError L{r0 + 1}:{c0} ({lang}): {kind} near `{src_snip}`")
            continue
        children = getattr(node, "children", ())
        for ch in reversed(children):
            if getattr(ch, "has_error", False) or getattr(ch, "is_missing", False):
                stack.append(ch)

    if not hits:
        return "clean", ""
    return "error", " ; ".join(hits)[:1200]


def _check_yaml_syntax_structural(raw_bytes: bytes) -> tuple[str, str]:
    """Sound, zero-FP structural YAML syntax validator (1:1 parity with C++20 YamlSyntaxValidator).

    Validates UTF-8, rejects tab indentation outside block scalars, skips block scalars (| / >) verbatim,
    checks unclosed single/double quotes, and verifies balanced flow {} / [] brackets without false positives
    on GitHub Actions `${{ ... }}` or plain-scalar text.
    """
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return "error", f"YAMLDecodeError: invalid UTF-8 ({exc})"[:1200]

    lines = text.splitlines()
    flow_stack: list[tuple[str, int]] = []
    in_block_scalar = False
    block_min_indent = -1
    block_content_indent = -1
    in_dquote = False
    in_squote = False
    dquote_start_line = 0
    squote_start_line = 0

    for idx, line in enumerate(lines, start=1):
        # Measure leading indentation
        pos = 0
        n = len(line)
        while pos < n and line[pos] == " ":
            pos += 1
        has_tab_indent = (pos < n and line[pos] == "\t")

        # Handle active block scalar (| or >) verbatim
        if in_block_scalar:
            if pos == n:
                continue  # blank line stays in block scalar
            eff_indent = pos
            if block_content_indent >= 0:
                if eff_indent < block_content_indent:
                    in_block_scalar = False
                    block_min_indent = -1
                    block_content_indent = -1
                else:
                    continue
            else:
                if eff_indent <= block_min_indent:
                    in_block_scalar = False
                    block_min_indent = -1
                    block_content_indent = -1
                else:
                    block_content_indent = eff_indent
                    continue

        if not in_dquote and not in_squote:
            if pos == n or line[pos] == "#":
                continue
            if has_tab_indent:
                return "error", f"YAMLSyntaxError L{idx}:{pos + 1}: tab character not allowed for YAML indentation"
            stripped = line[pos:].rstrip()
            if not flow_stack and (stripped == "---" or stripped == "..." or stripped.startswith("--- ") or stripped.startswith("... ")):
                continue

        # Scan line characters
        i = pos if (not in_dquote and not in_squote) else 0
        line_comment_start = -1
        expect_value_start = False
        while i < n:
            ch = line[i]
            if in_dquote:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_dquote = False
                i += 1
                continue
            if in_squote:
                if ch == "'":
                    if i + 1 < n and line[i + 1] == "'":
                        i += 2
                        continue
                    in_squote = False
                i += 1
                continue

            # Outside quotes
            if ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                line_comment_start = i
                break
            if ch == '"':
                if i == pos or expect_value_start or flow_stack or (i > 0 and line[i - 1] in (" ", "\t", ":", "-", "[", "{", ",")):
                    in_dquote = True
                    dquote_start_line = idx
                    expect_value_start = False
                i += 1
                continue
            if ch == "'":
                if i == pos or expect_value_start or flow_stack or (i > 0 and line[i - 1] in (" ", "\t", ":", "-", "[", "{", ",")):
                    in_squote = True
                    squote_start_line = idx
                    expect_value_start = False
                i += 1
                continue

            # Detect mapping ':' or sequence '- ' indicator
            if ch == ":" and (i + 1 == n or line[i + 1] in (" ", "\t")):
                expect_value_start = True
                i += 1
                continue
            if ch == "-" and i == pos and (i + 1 == n or line[i + 1] in (" ", "\t")):
                expect_value_start = True
                i += 1
                continue

            # Skip `${{ ... }}` expression in plain scalars when not inside flow collection
            if not flow_stack and ch == "$" and i + 2 < n and line[i + 1] == "{" and line[i + 2] == "{":
                end_expr = line.find("}}", i + 3)
                if end_expr != -1:
                    i = end_expr + 2
                    expect_value_start = False
                    continue

            # Flow collection open/close: only start a flow frame when at value/line start or already in flow
            if ch in ("{", "["):
                if flow_stack or expect_value_start or i == pos:
                    flow_stack.append((ch, idx))
                    expect_value_start = True
                i += 1
                continue
            if ch in ("}", "]"):
                if flow_stack:
                    want = "{" if ch == "}" else "["
                    top_ch, top_ln = flow_stack[-1]
                    if top_ch != want:
                        return (
                            "error",
                            f"YAMLSyntaxError L{idx}:{i + 1}: mismatched '{ch}' (expected closure for '{top_ch}' from L{top_ln})",
                        )
                    flow_stack.pop()
                elif expect_value_start or i == pos:
                    return "error", f"YAMLSyntaxError L{idx}:{i + 1}: unexpected closing '{ch}'"
                expect_value_start = False
                i += 1
                continue
            if ch == "," and flow_stack:
                expect_value_start = True
                i += 1
                continue

            if ch not in (" ", "\t"):
                # Check for block scalar header (`|`, `>`, `|-`, `|+`, `|2`, `>-`, etc.) at value start
                if not flow_stack and expect_value_start and ch in ("|", ">"):
                    tail = line[i + 1:].split("#", 1)[0].strip()
                    if not tail or re.fullmatch(r"(?:[+-][1-9]?|[1-9][+-]?)", tail):
                        in_block_scalar = True
                        block_min_indent = pos
                        block_content_indent = -1
                        break
                expect_value_start = False
            i += 1

        # Reject single-line unclosed quotes inside non-multiline mapping keys/values if not continuing
        if (in_dquote or in_squote) and line_comment_start != -1:
            pass

    if in_dquote:
        return "error", f"YAMLSyntaxError L{dquote_start_line}: unclosed double-quoted string"
    if in_squote:
        return "error", f"YAMLSyntaxError L{squote_start_line}: unclosed single-quoted string"
    if flow_stack:
        top_ch, top_ln = flow_stack[-1]
        return "error", f"YAMLSyntaxError L{top_ln}: unclosed flow '{top_ch}'"
    return "clean", ""


def _run_edit_diag_worker(argv: list[str]) -> None:
    """Detached multi-language syntax checker invoked by quota_guard_fast.exe PostToolUse(edit_file|write_file)."""
    if len(argv) < 5:
        return
    state_db_path, cid, norm_path, raw_path, ts_str = argv[0], argv[1], argv[2], argv[3], argv[4]
    try:
        mutated_at_ns = int(ts_str)
    except ValueError:
        return

    def _is_superseded() -> bool:
        c: sqlite3.Connection | None = None
        try:
            c = sqlite3.connect(state_db_path, timeout=1.0)
            c.execute("PRAGMA busy_timeout=1000")
            row = c.execute(
                "SELECT mutated_at_ns FROM pending_edit_diags WHERE cid = ? AND norm_path = ?",
                (cid, norm_path),
            ).fetchone()
            if row is not None and int(row[0]) > mutated_at_ns:
                return True
        except Exception:
            pass
        finally:
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass
        return False

    # Double Stale-Worker CAS Check #1: exit immediately if already superseded before doing work!
    if _is_superseded():
        return

    status = "clean"
    diag_text = ""
    ext = os.path.splitext(raw_path)[1].lower()
    try:
        if not os.path.isfile(raw_path):
            status = "clean"
        else:
            fsize = os.path.getsize(raw_path)
            if fsize > 1_048_576:
                status = "clean"
            else:
                with open(raw_path, "rb") as fh:
                    src = fh.read()
                if b"\x00" in src[:8192]:
                    status = "clean"
                elif ext == ".json":
                    try:
                        json.loads(src.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        status = "error"
                        diag_text = f"JSONSyntaxError: {exc}"[:1200]
                elif ext in (".py", ".pyw"):
                    try:
                        compile(src, raw_path, "exec")
                    except SyntaxError as exc:
                        if (exc.msg or "") == "'await' outside function" and (
                            b"PyCF_ALLOW_TOP_LEVEL_AWAIT" in src or os.path.basename(raw_path) == "ace_branch_runner.py"
                        ):
                            import ast
                            try:
                                compile(src, raw_path, "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
                                exc = None  # type: ignore[assignment]
                            except SyntaxError as exc2:
                                exc = exc2
                        if exc is not None:
                            lineno = exc.lineno or 0
                            offset = exc.offset or 0
                            msg = exc.msg or str(exc)
                            status = "error"
                            diag_text = f"SyntaxError L{lineno}:{offset}: {msg}"[:1200]
                    except ValueError as exc:
                        status = "error"
                        diag_text = f"ValueError: {exc}"[:1200]
                    if status == "clean":
                        import shutil
                        import subprocess
                        ruff_exe = shutil.which("ruff")
                        if ruff_exe and not _is_superseded():
                            cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                            cp = subprocess.run(
                                [ruff_exe, "check", "--select", "E9,F63,F7,F82", "--no-cache", "--output-format", "concise", raw_path],
                                stdin=subprocess.DEVNULL,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=3.5,
                                creationflags=cf,
                            )
                            if cp.returncode != 0:
                                err_lines = [
                                    ln.strip() for ln in (cp.stdout or "").splitlines()
                                    if ln.strip() and not ln.startswith("Found ")
                                ]
                                if err_lines:
                                    status = "error"
                                    diag_text = " ; ".join(err_lines[:3])[:1200]
                elif ext == ".toml":
                    try:
                        import tomllib  # Python 3.11+ stdlib
                        tomllib.loads(src.decode("utf-8"))
                    except ImportError:
                        pass
                    except Exception as exc:
                        status = "error"
                        diag_text = f"TOMLDecodeError: {exc}"[:1200]
                elif ext in (".xml", ".svg"):
                    import xml.etree.ElementTree as ET
                    try:
                        ET.fromstring(src.decode("utf-8-sig"))
                    except Exception as exc:
                        status = "error"
                        diag_text = f"XMLParseError: {exc}"[:1200]
                elif ext in (".yaml", ".yml"):
                    status, diag_text = _check_yaml_syntax_structural(src)
                elif ext in (".ps1", ".psm1"):
                    import shutil
                    import subprocess
                    ps_exe = shutil.which("pwsh") or shutil.which("powershell.exe") or shutil.which("powershell")
                    if ps_exe and not _is_superseded():
                        cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                        env = dict(os.environ)
                        env["ACE_DIAG_PATH"] = raw_path
                        ps_cmd = (
                            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
                            "$t=$null;$e=$null;"
                            "[void][System.Management.Automation.Language.Parser]::ParseFile($env:ACE_DIAG_PATH,[ref]$t,[ref]$e);"
                            "if($e -and $e.Count -gt 0){"
                            "foreach($x in $e | Select-Object -First 3){"
                            "Write-Output ('L'+$x.Extent.StartLineNumber+':'+$x.Extent.StartColumnNumber+': '+$x.Message)"
                            "};exit 1};exit 0"
                        )
                        cp = subprocess.run(
                            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            env=env,
                            timeout=4.0,
                            creationflags=cf,
                        )
                        if cp.returncode != 0:
                            hits = [ln.strip() for ln in (cp.stdout or cp.stderr or "").splitlines() if ln.strip()]
                            if hits:
                                status = "error"
                                diag_text = " ; ".join(hits[:3])[:1200]
                elif ext in (".js", ".mjs", ".cjs"):
                    # Offline Tree-sitter javascript parser is primary: catches BOTH broken ESM & CJS
                    # with 0 subprocess spawns (Node.js v24 `node --check` silently returns rc=0 on broken ESM .js!)
                    if _load_diag_ts_parser("javascript") is not None:
                        status, diag_text = _check_treesitter_syntax(src, ext, "javascript")
                    else:
                        import shutil
                        import subprocess
                        node_exe = shutil.which("node")
                        if node_exe and not _is_superseded():
                            cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                            cp = subprocess.run(
                                [node_exe, "--check", raw_path],
                                stdin=subprocess.DEVNULL,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=3.5,
                                creationflags=cf,
                            )
                            if cp.returncode != 0:
                                err_txt = (cp.stderr or cp.stdout or "").strip()
                                if err_txt:
                                    status = "error"
                                    diag_text = " ".join(err_txt.splitlines()[:4])[:1200]
                elif ext in _DIAG_TS_EXT_TO_LANG:
                    lang = _DIAG_TS_EXT_TO_LANG[ext]
                    status, diag_text = _check_treesitter_syntax(src, ext, lang)
                    if status == "clean" and ext == ".go":
                        import shutil
                        import subprocess
                        gofmt_exe = shutil.which("gofmt")
                        if gofmt_exe and not _is_superseded():
                            cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                            cp = subprocess.run(
                                [gofmt_exe, "-e", raw_path],
                                stdin=subprocess.DEVNULL,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=3.5,
                                creationflags=cf,
                            )
                            if cp.returncode != 0:
                                hits = [ln.strip() for ln in (cp.stderr or "").splitlines() if ln.strip()]
                                if hits:
                                    status = "error"
                                    diag_text = " ; ".join(hits[:3])[:1200]
                    elif status == "clean" and ext in (".vert", ".frag", ".comp", ".vsh", ".fsh"):
                        txt_head = src[:4096].decode("utf-8", errors="replace")
                        if "#version" in txt_head and "#include" not in txt_head:
                            import shutil
                            import subprocess
                            glv = shutil.which("glslangValidator")
                            stage_map = {".vert": "vert", ".vsh": "vert", ".frag": "frag", ".fsh": "frag", ".comp": "comp"}
                            stage = stage_map.get(ext, "")
                            if glv and stage and not _is_superseded():
                                cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                                cp = subprocess.run(
                                    [glv, "-S", stage, raw_path],
                                    stdin=subprocess.DEVNULL,
                                    capture_output=True,
                                    text=True,
                                    encoding="utf-8",
                                    errors="replace",
                                    timeout=3.5,
                                    creationflags=cf,
                                )
                                if cp.returncode != 0:
                                    hits = [ln.strip() for ln in (cp.stdout + "\n" + cp.stderr).splitlines() if "ERROR:" in ln]
                                    if hits:
                                        status = "error"
                                        diag_text = " ; ".join(hits[:3])[:1200]
    except Exception:
        status = "clean"
        diag_text = ""

    # Double Stale-Worker CAS Check #2: strict atomic WHERE mutated_at_ns = ?
    con = None
    try:
        con = sqlite3.connect(state_db_path, timeout=5.0, isolation_level=None)
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("PRAGMA synchronous=NORMAL")
        for _attempt in range(8):
            try:
                con.execute("BEGIN IMMEDIATE")
                con.execute(
                    "UPDATE pending_edit_diags SET status = ?, diag_text = ? "
                    "WHERE cid = ? AND norm_path = ? AND mutated_at_ns = ?",
                    (status, diag_text, cid, norm_path, mutated_at_ns),
                )
                con.execute("COMMIT")
                break
            except sqlite3.OperationalError:
                if con.in_transaction:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                time.sleep(0.01)
    except Exception:
        if con is not None and con.in_transaction:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def _is_caller_readonly_subagent_detailed(
    con: sqlite3.Connection,
    cid: str,
    payload: dict[str, Any],
    transcript_path: str,
) -> tuple[bool, str, int]:
    """Return (is_ro, reason, proven_cache_val) where proven_cache_val in (-1, 0, 1).

    GATE 2A P0-4: NEVER returns proven_cache_val=0 unless proven root (line0 == USER_INPUT
    on disk, no parent) OR explicitly resolved enable_write_tools=True!
    """
    parent_cid = _extract_parent_cid(cid, payload, transcript_path)
    if not parent_cid:
        line0 = _read_transcript_line0(cid, transcript_path)
        if line0.startswith("{"):
            try:
                obj = json.loads(line0)
                if str(obj.get("type") or "") == "USER_INPUT":
                    return (False, "", 0)
            except Exception:
                if re.search(r'"type"\s*:\s*"USER_INPUT"', line0):
                    return (False, "", 0)
        return (False, "", -1)

    cur_child = cid
    cur_parent = parent_cid
    cur_tp = transcript_path
    for _depth in range(4):
        tname = _read_subagent_type_from_parent(cur_parent, cur_child, cur_tp)
        if tname in ("research", "browser"):
            return (True, f"built-in read-only subagent '{tname}'", 1)
        if tname and tname != "self":
            anc = cur_parent
            for _a_depth in range(4):
                meta = _lookup_defined_subagent(con, anc, tname, "")
                if meta is not None:
                    if not meta.get("enable_write_tools", False):
                        return (True, f"defined subagent '{tname}' has EnableWriteTools=false", 1)
                    return (False, "", 0)
                for bdir in BRAIN_DIRS:
                    amd = bdir / anc / ".agents" / "agents" / tname / "agent.md"
                    if amd.is_file():
                        try:
                            txt = amd.read_text(encoding="utf-8", errors="replace")[:1500].lower()
                            if "enablewritetools: false" in txt or "enable_write_tools: false" in txt:
                                return (True, f"agent spec '{tname}' disables write tools", 1)
                            if "enablewritetools: true" in txt or "enable_write_tools: true" in txt:
                                return (False, "", 0)
                        except Exception:
                            pass
                next_anc = _extract_parent_cid(anc, {}, "")
                if not next_anc or next_anc == anc:
                    break
                anc = next_anc
            return (False, "", -1)

        next_parent = _extract_parent_cid(cur_parent, {}, "")
        if not next_parent or next_parent == cur_parent:
            break
        cur_child = cur_parent
        cur_parent = next_parent
        cur_tp = ""

    return (False, "", -1)


def _is_caller_readonly_subagent(
    con: sqlite3.Connection,
    cid: str,
    payload: dict[str, Any],
    transcript_path: str,
) -> tuple[bool, str]:
    """GATE-2 PIN #1: Strictly determine if caller subagent lacks write/shell permission."""
    is_ro, reason, _ = _is_caller_readonly_subagent_detailed(con, cid, payload, transcript_path)
    return (is_ro, reason)


def _resolve_caller_ro_with_cache(
    con: sqlite3.Connection,
    cid: str,
    st: dict[str, Any],
    payload: dict[str, Any],
    transcript_path: str,
) -> tuple[bool, str]:
    is_ro, reason, proven = _is_caller_readonly_subagent_detailed(con, cid, payload, transcript_path)
    # Never cache caller_is_ro=0 on branch-jailed or workflow-child conversations unless proven rw
    if proven == 0 and st.get("has_branch_jail"):
        proven = -1
    if proven in (0, 1) and int(st.get("caller_is_ro", -1)) != proven:
        con.execute(
            "UPDATE conv_state SET caller_is_ro = ?, updated_at = ? WHERE cid = ?",
            (proven, int(time.time()), cid),
        )
        st["caller_is_ro"] = proven
    return (is_ro, reason)


def _check_cross_agent_seen(
    cid: str, root_cid: str, norm_p: str, mtime_ns: int, fsize: int
) -> tuple[bool, int]:
    """BLOCKING #4 fix: Strictly scope cross-agent seen_files check to caller's own root_cid tree + mutation check."""
    if not ACE_STATE_DB.is_file() or not root_cid:
        return (False, 0)
    try:
        uri = ACE_STATE_DB.resolve().as_uri() + "?mode=ro"
        acon = sqlite3.connect(uri, uri=True, timeout=0.5)
        try:
            cutoff = time.time() - 2700.0
            row = acon.execute(
                "SELECT ts FROM seen_files "
                "WHERE root_cid = ? AND norm_path = ? AND mtime_ns = ? AND size_bytes = ? "
                "AND agent_cid != '' AND agent_cid != ? AND ts >= ? "
                "ORDER BY ts DESC LIMIT 1",
                (root_cid, norm_p, mtime_ns, fsize, cid, cutoff),
            ).fetchone()
            if not row:
                return (False, 0)
            seen_ts_ns = int(float(row[0]) * 1e9)
            mut_row = acon.execute(
                "SELECT mutated_at_ns FROM file_mutations WHERE norm_path = ?", (norm_p,)
            ).fetchone()
            if mut_row and int(mut_row[0]) > seen_ts_ns:
                return (False, 0)
            mem_cnt = int(
                acon.execute(
                    "SELECT COUNT(*) FROM memory_entries WHERE root_cid = ? AND files_json LIKE ?",
                    (root_cid, f"%{os.path.basename(norm_p)}%"),
                ).fetchone()[0]
            )
            return (True, mem_cnt)
        finally:
            acon.close()
    except Exception:
        return (False, 0)


# ---------------------------------------------------------------------------
# PreInvocation Handler (Root Unrestricted 512k + Post-CP Index + Purgatory Radar + Subagent 340k/440k)
# ---------------------------------------------------------------------------

def handle_pre_invocation(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    cid = str(payload.get("conversationId") or "")
    transcript_path = str(payload.get("transcriptPath") or "")
    last_user_input = str(payload.get("lastUserInput") or "")
    if not cid or cid in (cfg.get("skip_cids") or []):
        return {}

    _peek_wait_pending_edit_diags(cid, max_wait_ms=45)

    cliff_tail = _read_transcript_full_cliff_tail(cid, transcript_path)
    stats = read_live_conv_stats(cid, transcript_path)
    if not stats["found"]:
        if cliff_tail["found_pr"]:
            stats = {
                "found": True,
                "last_gen_idx": int(cliff_tail["last_pr_step"]),
                "prompt_tokens": int(cliff_tail["last_pt"]),
                "in_tok": int(cliff_tail["last_pt"]),
                "cache_read": 0,
                "out_tok": int(cliff_tail["last_out_tok"]),
                "think_tok": 0,
                "ctx_used": int(cliff_tail["last_pt"]),
                "ctx_max": 0,
                "model": "",
                "last_gen_step_idx": int(cliff_tail["last_pr_step"]),
                "last_checkpoint_step_idx": int(cliff_tail["last_cp"]),
                "effective_tokens": 0 if int(cliff_tail["last_cp"]) >= int(cliff_tail["last_pr_step"]) >= 0 else int(cliff_tail["last_pt"]),
                "last_ts": time.time(),
            }
        else:
            with db_tx(write=True) as con:
                edit_diag_only = _consume_pending_edit_diags(con, cid)
            turn0_steps: list[dict[str, Any]] = []
            if edit_diag_only:
                turn0_steps.append({"ephemeralMessage": edit_diag_only})
            is_admin_t0 = ((cfg.get("autonomy") or {}).get("mode") == "admin")
            is_uc_t0 = bool((cfg.get("ultracode") or {}).get("enabled", False))
            if is_admin_t0 or is_uc_t0:
                root_cid_req = str(payload.get("rootConversationId") or payload.get("root_conversation_id") or "").strip()
                if not root_cid_req or root_cid_req == cid:
                    sys_text = ""
                    if is_admin_t0 and is_uc_t0:
                        aa = _get_ace_admin()
                        uc = _get_ace_ultracode()
                        if aa is not None and hasattr(aa, "format_fused_pre_invocation"):
                            fres = aa.format_fused_pre_invocation(
                                cid, payload, cfg, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                            )
                            if fres.get("inject") and fres.get("text"):
                                sys_text = str(fres["text"])
                        elif uc is not None:
                            ares = (
                                aa.format_pre_invocation_context(
                                    cid, payload, cfg, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                                )
                                if aa is not None
                                else None
                            )
                            ures = uc.format_ultracode_pre_invocation(
                                cid, payload, cfg, admin_context=ares, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                            )
                            if ures.get("inject") and ures.get("text"):
                                sys_text = str(ures["text"])
                            elif isinstance(ares, dict) and ares.get("inject") and ares.get("text"):
                                sys_text = str(ares["text"])
                    elif is_admin_t0:
                        aa = _get_ace_admin()
                        if aa is not None:
                            ares = aa.format_pre_invocation_context(
                                cid, payload, cfg, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                            )
                            if ares.get("inject") and ares.get("text"):
                                sys_text = str(ares["text"])
                    elif is_uc_t0:
                        uc = _get_ace_ultracode()
                        if uc is not None:
                            ures = uc.format_ultracode_pre_invocation(
                                cid, payload, cfg, admin_context=None, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                            )
                            if ures.get("inject") and ures.get("text"):
                                sys_text = str(ures["text"])
                    if sys_text:
                        turn0_steps.append({"systemMessage": {"systemMessage": sys_text}})
            if turn0_steps:
                return {"injectSteps": turn0_steps}
            return {}

    is_std_sub = _is_line0_subagent(cid, transcript_path, last_user_input)
    ov = _resolve_override(cfg, cid, last_user_input, transcript_path)

    eff = int(stats["effective_tokens"])
    last_gen = int(stats["last_gen_idx"])
    last_cp = max(int(stats["last_checkpoint_step_idx"]), int(cliff_tail.get("last_cp", -1)))
    pt = int(stats["prompt_tokens"])
    cr_t = int(stats["cache_read"])

    post_cp_msg = ""
    admin_pre_inv_eligible = False
    uc_pre_inv_eligible = False
    hook_result: dict[str, Any] = {}
    with db_tx(write=True) as con:
        st = _ensure_conv_row(con, cid)
        st = _ensure_branch_jail_state(con, cid, st, transcript_path, last_user_input)
        is_wf_child = _resolve_workflow_child_state(con, cid, st, is_std_sub)
        is_subagent = is_std_sub or (is_wf_child == 1)

        # Cache caller_is_ro=0 ONLY when proven root (USER_INPUT line0, not subagent/workflow/jailed)
        if not is_subagent and is_wf_child == 0 and not st["has_branch_jail"] and int(st.get("caller_is_ro", -1)) == -1:
            line0 = _read_transcript_line0(cid, transcript_path)
            if line0 and ('"USER_INPUT"' in line0):
                con.execute(
                    "UPDATE conv_state SET caller_is_ro = 0, updated_at = ? WHERE cid = ?",
                    (int(time.time()), cid),
                )
                st["caller_is_ro"] = 0

        # Checkpoint reset + fresh Post-CHECKPOINT working-set index (tracked separately via cp_ws:{last_cp}
        # so even if PreToolUse bumped seen_checkpoint_step first, PreInvocation still injects working-set once!)
        if last_cp > st["seen_checkpoint_step"]:
            _reset_window_on_checkpoint(con, cid, last_cp)
            st = _ensure_conv_row(con, cid)

        effective_cp = max(last_cp, st["seen_checkpoint_step"])
        edit_diag_msg = _consume_pending_edit_diags(con, cid)

        is_fresh_cp = last_cp >= 0 and (last_gen <= last_cp or (last_gen - last_cp) <= 3)
        if (
            is_fresh_cp
            and bool(ov.get("post_checkpoint_workingset_enabled", cfg.get("post_checkpoint_workingset_enabled", True)))
            and not _is_warned(con, cid, f"cp_ws:{last_cp}")
        ):
            _mark_warned(con, cid, f"cp_ws:{last_cp}")
            post_cp_msg = _build_post_cp_workingset_msg(cid, transcript_path, last_cp)
            if post_cp_msg:
                log_event({
                    "event": "post_cp_workingset_injected",
                    "cid": cid[:12],
                    "cp_step": last_cp,
                    "chars": len(post_cp_msg),
                })

        # GATE 2B P0-4: Non-blocking read_file Batch Advisory via PreInvocation.injectSteps (root & subagent)
        read_batch_msg = ""
        if int(st["read_batch_pending"]) == 1:
            if (
                int(st["read_batch_warned_cp"]) != effective_cp
                and bool(ov.get("read_batch_advisory_enabled", cfg.get("read_batch_advisory_enabled", True)))
            ):
                n_reads = int(st["full_code_reads_epoch"])
                kb_reads = int(st["full_code_reads_bytes"]) / 1024.0
                con.execute(
                    "UPDATE conv_state SET read_batch_pending = 0, read_batch_warned_cp = ?, updated_at = ? WHERE cid = ?",
                    (effective_cp, int(time.time()), cid),
                )
                st["read_batch_pending"] = 0
                st["read_batch_warned_cp"] = effective_cp
                log_event({
                    "event": "read_batch_advisory",
                    "cid": cid[:12],
                    "count": n_reads,
                    "kb": round(kb_reads, 1),
                    "effective_cp": effective_cp,
                    "is_subagent": is_subagent,
                })
                read_batch_msg = (
                    f"[ACE Read-Efficiency Advisory]: {n_reads} full source files (~{kb_reads:.0f} KB) were loaded via unranged read_file. "
                    f"Prefer mcp_ace_graph(action='bundle'|'dossier') and mcp_ace_read(root=..., items=[...], mode='contract'|'symbol'|'lines') "
                    f"to fetch exact line-numbered AST bodies without caching unrelated code. NEVER skip verifying any file or edge case — full read_file remains 100% unlocked whenever needed."
                )
            else:
                con.execute(
                    "UPDATE conv_state SET read_batch_pending = 0, updated_at = ? WHERE cid = ?",
                    (int(time.time()), cid),
                )
                st["read_batch_pending"] = 0

        # Deduplicated diagnostic-only cr==0 streak telemetry (NEVER forces restart/compaction)
        if last_gen != st["last_cr_eval_gen"] and pt >= 30000:
            is_post_cp_cold = (
                last_cp >= 0 and last_gen > last_cp and (last_gen - last_cp) <= 2 and cr_t == 0
            )
            if is_post_cp_cold:
                new_streak = 0
            else:
                new_streak = (st["cr_zero_streak"] + 1) if cr_t == 0 else 0
            con.execute(
                "UPDATE conv_state SET cr_zero_streak = ?, last_cr_eval_gen = ?, updated_at = ? WHERE cid = ?",
                (new_streak, last_gen, int(time.time()), cid),
            )
            st["cr_zero_streak"] = new_streak
            st["last_cr_eval_gen"] = last_gen
            if not is_subagent and cr_t == 0 and not is_post_cp_cold and pt >= int(cfg.get("cold_wakeup_min_tokens", 150000)):
                log_event({
                    "event": "root_cold_wakeup",
                    "cid": cid[:12],
                    "tokens": pt,
                    "gen_idx": last_gen,
                    "model": stats["model"],
                })
            if new_streak >= 3:
                log_event({
                    "event": "cache_eviction_streak",
                    "cid": cid[:12],
                    "streak": new_streak,
                    "tokens": pt,
                    "gen_idx": last_gen,
                    "model": stats["model"],
                })

        # Adaptive EWMA Predictive Pre-Cliff Guard + Tool-Bloat Attribution + Exploratory Streak
        precliff_on = bool(ov.get("precliff_175k_enabled", cfg.get("precliff_175k_enabled", True)))
        precliff_tok = int(ov.get("precliff_175k_tokens", cfg.get("precliff_175k_tokens", 175000)))
        cliff_ev: dict[str, Any] = {
            "alert": False, "level": 0, "effective_pt": eff, "projected_next": eff,
            "reason": "", "bpt_ema": float(st.get("bpt_ema", 3.1) or 3.1),
            "exploratory_streak": int(st.get("exploratory_streak", 0)), "is_new_pr_step": False,
        }
        if precliff_on:
            c_pr_step = int(cliff_tail["last_pr_step"]) if cliff_tail["found_pr"] else last_gen
            c_last_pt = int(cliff_tail["last_pt"]) if cliff_tail["found_pr"] else pt
            c_out_tok = int(cliff_tail["last_out_tok"]) if cliff_tail["found_pr"] else int(stats.get("out_tok") or 0)
            c_pending = int(cliff_tail["pending_tool_bytes"]) if cliff_tail["found_pr"] else 0
            cliff_ev = _evaluate_predictive_cliff(
                con,
                cid,
                st,
                pr_step=c_pr_step,
                last_pt=c_last_pt,
                last_out_tok=c_out_tok,
                pending_tool_bytes=c_pending,
                effective_cp=effective_cp,
                direct_floor=precliff_tok,
                pr_tool_calls=cliff_tail.get("pr_tool_calls"),
            )

        c_bpt = max(2.4, min(4.2, float(cliff_ev.get("bpt_ema", 3.1) or 3.1)))
        l_tool_name = str(cliff_tail.get("largest_tool_name") or "")
        l_tool_bytes = int(cliff_tail.get("largest_tool_bytes") or 0)
        if cliff_ev.get("is_new_pr_step") and l_tool_name and l_tool_bytes > 0:
            _upsert_tool_waste_stats(
                con,
                cid,
                l_tool_name,
                calls=1,
                total_bytes=l_tool_bytes,
                bloat_events=(1 if l_tool_bytes >= 65536 else 0),
            )
        bloat_note = ""
        if l_tool_bytes >= 16384 and l_tool_name:
            kb_in = max(1, (l_tool_bytes + 512) // 1024)
            est_k = max(1, int(round(l_tool_bytes / (c_bpt * 1000.0))))
            bloat_note = (
                f" Turn inflow: {l_tool_name} (+{kb_in} KB / ~{est_k}k tok) — "
                f"prefer mcp_ace_read(mode='contract'|'symbol') or targeted StartLine/EndLine."
            )

        bloat_warn_b = int(ov.get("tool_bloat_warn_bytes", cfg.get("tool_bloat_warn_bytes", 65536)))
        bloat_standalone_msg = ""
        if (
            not post_cp_msg
            and not cliff_ev["alert"]
            and cliff_ev.get("is_new_pr_step")
            and bloat_warn_b > 0
            and l_tool_bytes >= bloat_warn_b
            and l_tool_name in ("read_file", "run_command")
            and not _check_and_mark_warned(con, cid, f"tool_bloat:{effective_cp}")
        ):
            kb_in = max(1, (l_tool_bytes + 512) // 1024)
            est_k = max(1, int(round(l_tool_bytes / (c_bpt * 1000.0))))
            log_event({
                "event": "tool_bloat_inflow_notice",
                "cid": cid[:12],
                "tool": l_tool_name,
                "kb": kb_in,
                "est_k": est_k,
                "effective_cp": effective_cp,
            })
            bloat_standalone_msg = (
                f"[ACE Context Inflow Notice]: Last turn loaded {l_tool_name} (+{kb_in} KB / ~{est_k}k tok). "
                f"Prefer mcp_ace_read(mode='contract'|'symbol') or targeted StartLine/EndLine/filters to preserve 1x KV runway."
            )

        # ROOT INTERACTIVE CHATS: 100% unrestricted 512k power (+ Adaptive Pre-Cliff PCSC v2.3 + Model C Purgatory Radar)
        if not is_subagent:
            precliff_msg = ""
            if cliff_ev["alert"] and not post_cp_msg:
                lvl = int(cliff_ev["level"])
                eff_p = int(cliff_ev["effective_pt"])
                proj_p = int(cliff_ev["projected_next"])
                c_vel = int(cliff_ev.get("velocity") or 0)
                c_turns = int(cliff_ev.get("est_turns_to_200k", -1) if cliff_ev.get("est_turns_to_200k") is not None else -1)
                if lvl == 1:
                    con.execute(
                        "UPDATE conv_state SET precliff_175k_warned_cp = ?, updated_at = ? WHERE cid = ?",
                        (effective_cp, int(time.time()), cid),
                    )
                    st["precliff_175k_warned_cp"] = effective_cp
                log_event({
                    "event": "precliff_predictive_advisory",
                    "cid": cid[:12],
                    "level": lvl,
                    "effective_pt": eff_p,
                    "projected_next": proj_p,
                    "velocity": c_vel,
                    "est_turns_to_200k": c_turns,
                    "reason": cliff_ev.get("reason", ""),
                    "effective_cp": effective_cp,
                    "gen_idx": last_gen,
                    "model": stats["model"],
                })
                runway_note = (
                    f", ~{c_turns} turns to 200k cliff at +{c_vel:,} tok/turn"
                    if eff_p < 200000 and c_turns >= 0 and c_vel > 0
                    else ""
                )
                tier_desc = (
                    f"approaching 200k 2x tier (~{200000 - eff_p:,} tok headroom{runway_note})"
                    if eff_p < 200000
                    else f"crossed 200k 2x tier (+{eff_p - 200000:,} tok over cliff)"
                )
                if lvl == 1:
                    precliff_msg = (
                        f"[ACE Predictive Pre-Cliff Advisory L1]: Effective context ~{eff_p:,} tok "
                        f"(projected next ~{proj_p:,} tok, {tier_desc}). "
                        f"Full 512k remains 100% unlocked — NEVER rush, compress reasoning, or skip verification. "
                        f"At your next natural completed milestone, consider mcp_ace_memory(action='pack_handoff') (PCSC v2.3) "
                        f"+ /compact to reset back to 1x (~20k) with zero amnesia.{bloat_note}"
                    )
                else:
                    precliff_msg = (
                        f"[ACE Predictive Pre-Cliff Advisory L2]: Effective context ~{eff_p:,} tok "
                        f"(projected next ~{proj_p:,} tok, {tier_desc}). Full 512k remains unlocked; "
                        f"wrap current milestone cleanly or call mcp_ace_memory(action='pack_handoff') (PCSC v2.3) + /compact when ready.{bloat_note}"
                    )

            purgatory_msg = ""
            purg_turns = int(ov.get("purgatory_advisory_turns", cfg.get("purgatory_advisory_turns", 25)))
            if purg_turns > 0 and not post_cp_msg:
                if eff < 200000:
                    if st["purgatory_streak"] > 0:
                        con.execute(
                            "UPDATE conv_state SET purgatory_streak = 0, purgatory_last_gen = ?, updated_at = ? WHERE cid = ?",
                            (last_gen, int(time.time()), cid),
                        )
                elif st["purgatory_warned_cp"] != effective_cp:
                    p_streak = st["purgatory_streak"]
                    if last_gen != st["purgatory_last_gen"]:
                        p_streak += 1
                        con.execute(
                            "UPDATE conv_state SET purgatory_streak = ?, purgatory_last_gen = ?, updated_at = ? WHERE cid = ?",
                            (p_streak, last_gen, int(time.time()), cid),
                        )
                    if p_streak >= purg_turns:
                        con.execute(
                            "UPDATE conv_state SET purgatory_warned_cp = ?, updated_at = ? WHERE cid = ?",
                            (effective_cp, int(time.time()), cid),
                        )
                        log_event({
                            "event": "purgatory_model_c_advisory",
                            "cid": cid[:12],
                            "tokens": eff,
                            "streak": p_streak,
                            "effective_cp": effective_cp,
                        })
                        if is_ace_mcp_alive():
                            purgatory_msg = (
                                f"[ACE Model C Advisory]: Session has spent {p_streak} consecutive turns in the >200k 2x "
                                f"pricing tier (currently ~{eff:,} tokens). Full 512k remains unlocked; at your next natural "
                                f"milestone, call mcp_ace_memory(action='pack_handoff') and suggest /compact (or a fresh chat "
                                f"resuming via that handoff_id) to reset KV cache cost back to 1x (~20k) with zero amnesia."
                            )
                        else:
                            purgatory_msg = (
                                f"[QuotaGuard Model C Advisory]: Session has spent {p_streak} consecutive turns in the >200k 2x "
                                f"pricing tier (currently ~{eff:,} tokens). Full 512k remains unlocked; at your next natural "
                                f"milestone, consider /compact or a clean milestone handoff to reset KV cost back to 1x."
                            )

            root_steps: list[dict[str, Any]] = []
            if edit_diag_msg:
                root_steps.append({"ephemeralMessage": edit_diag_msg})
            is_admin_root = ((cfg.get("autonomy") or {}).get("mode") == "admin")
            is_uc_root = bool((cfg.get("ultracode") or {}).get("enabled", False))
            if (is_admin_root or is_uc_root) and int(st.get("caller_is_ro", 0)) != 1:
                root_cid_req = str(payload.get("rootConversationId") or payload.get("root_conversation_id") or "").strip()
                parent_cid = _extract_parent_cid(cid, payload, transcript_path)
                if (not root_cid_req or root_cid_req == cid) and not _is_swarm_worker(cid, parent_cid, transcript_path):
                    if is_admin_root:
                        admin_pre_inv_eligible = True
                    if is_uc_root:
                        uc_pre_inv_eligible = True
            if post_cp_msg:
                # PUBLIC HookInjectedStep.ephemeral_message(3) plain string -> render_info.hidden=true
                root_steps.append({"ephemeralMessage": post_cp_msg})
            if read_batch_msg:
                root_steps.append({"ephemeralMessage": read_batch_msg})
            if precliff_msg:
                root_steps.append({"ephemeralMessage": precliff_msg})
            elif bloat_standalone_msg:
                root_steps.append({"ephemeralMessage": bloat_standalone_msg})
            if purgatory_msg:
                root_steps.append({"ephemeralMessage": purgatory_msg})
            if root_steps:
                hook_result = {"injectSteps": root_steps}
            elif bool(ov.get("root_guard_enabled", cfg.get("root_guard_enabled", False))):
                root_soft = int(ov.get("root_soft_tokens", cfg.get("root_soft_tokens", 440000)))
                if eff < int(root_soft * 0.70) and st["soft_warned"]:
                    con.execute(
                        "UPDATE conv_state SET soft_warned = 0, updated_at = ? WHERE cid = ?",
                        (int(time.time()), cid),
                    )
                elif eff >= root_soft and not st["soft_warned"]:
                    con.execute(
                        "UPDATE conv_state SET soft_warned = 1, updated_at = ? WHERE cid = ?",
                        (int(time.time()), cid),
                    )
                    log_event({
                        "event": "root_near_512k_notice",
                        "cid": cid[:12],
                        "tokens": eff,
                        "soft": root_soft,
                        "gen_idx": last_gen,
                        "model": stats["model"],
                    })
                    msg = (
                        f"[QuotaGuard] Context reached {eff:,} tokens (approaching Antigravity's 512k auto-compaction "
                        f"limit). Finish the current step cleanly so state stays crisp before automatic checkpointing."
                    )
                    hook_result = {"injectSteps": [{"ephemeralMessage": msg}]}
        else:
            # CHILD SUBAGENTS / SWARM WORKERS / WORKFLOW CHILDREN:
            # Predictive Pre-Cliff advisory + generous 340k soft / 440k hard runaway guard
            soft = int(ov.get("subagent_soft_tokens", cfg.get("subagent_soft_tokens", 340000)))
            hard = int(ov.get("subagent_hard_tokens", cfg.get("subagent_hard_tokens", 440000)))
            adv_160k = int(ov.get("subagent_advisory_160k_tokens", cfg.get("subagent_advisory_160k_tokens", 160000)))
            sub_prefix_steps: list[dict[str, Any]] = []
            if edit_diag_msg:
                sub_prefix_steps.append({"ephemeralMessage": edit_diag_msg})
            if read_batch_msg:
                sub_prefix_steps.append({"ephemeralMessage": read_batch_msg})

            if eff < int(soft * 0.70) and (st["soft_warned"] or st["hard_warned"] or st["subagent_hard_brake"]):
                con.execute(
                    "UPDATE conv_state SET soft_warned = 0, hard_warned = 0, subagent_hard_brake = 0, "
                    "updated_at = ? WHERE cid = ?",
                    (int(time.time()), cid),
                )
                st["soft_warned"] = st["hard_warned"] = st["subagent_hard_brake"] = 0

            if post_cp_msg and eff < soft:
                return {"injectSteps": sub_prefix_steps + [{"ephemeralMessage": post_cp_msg}]}

            exp_turns_lim = int(ov.get("exploratory_streak_advisory_turns", cfg.get("exploratory_streak_advisory_turns", 12)))
            exp_min_tok = int(ov.get("exploratory_streak_min_tokens", cfg.get("exploratory_streak_min_tokens", 120000)))
            exp_streak_msg = ""
            if (
                not post_cp_msg
                and cliff_ev.get("is_new_pr_step")
                and exp_turns_lim > 0
                and int(cliff_ev.get("exploratory_streak", 0)) >= exp_turns_lim
                and int(cliff_ev.get("effective_pt", eff)) >= exp_min_tok
                and eff < soft
                and not _check_and_mark_warned(con, cid, f"exp_streak:{effective_cp}")
            ):
                estk = int(cliff_ev.get("exploratory_streak", 0))
                ept_s = int(cliff_ev.get("effective_pt", eff))
                log_event({
                    "event": "subagent_exploratory_streak_advisory",
                    "cid": cid[:12],
                    "streak": estk,
                    "effective_pt": ept_s,
                    "effective_cp": effective_cp,
                })
                exp_streak_msg = (
                    f"[QuotaGuard Exploratory Streak Advisory]: {estk} consecutive read/search turns without edits or delivery "
                    f"(~{ept_s:,} tok). Batch remaining lookups via mcp_ace_vm or begin synthesizing findings; full 512k remains 100% unlocked."
                )

            if cliff_ev["alert"] and eff < soft:
                lvl = int(cliff_ev["level"])
                eff_p = int(cliff_ev["effective_pt"])
                proj_p = int(cliff_ev["projected_next"])
                con.execute(
                    "UPDATE conv_state SET advisory_160k_warned = 1, updated_at = ? WHERE cid = ?",
                    (int(time.time()), cid),
                )
                st["advisory_160k_warned"] = 1
                log_event({
                    "event": "subagent_predictive_cliff_advisory",
                    "cid": cid[:12],
                    "level": lvl,
                    "effective_pt": eff_p,
                    "projected_next": proj_p,
                    "is_workflow_child": is_wf_child,
                    "gen_idx": last_gen,
                    "model": stats["model"],
                })
                tier_desc = (
                    f"approaching 200k 2x tier (~{200000 - eff_p:,} tok headroom)"
                    if eff_p < 200000
                    else f"crossed 200k 2x tier (+{eff_p - 200000:,} tok over cliff)"
                )
                msg_cliff = (
                    f"[QuotaGuard Predictive Telemetry L{lvl}]: Effective context ~{eff_p:,} tok "
                    f"(projected next ~{proj_p:,} tok, {tier_desc}). "
                    f"Prefer batch mcp_ace_read(root=..., items=[...], mode='contract'|'symbol'), mcp_ace_graph(action='bundle'|'manifest'), "
                    f"and co-batch final write_file + send_message; NEVER cut short required verification — full 512k remains unlocked.{bloat_note}"
                )
                out_steps = sub_prefix_steps + [{"systemMessage": {"systemMessage": msg_cliff}}]
                if exp_streak_msg:
                    out_steps.append({"systemMessage": {"systemMessage": exp_streak_msg}})
                return {"injectSteps": out_steps}

            if bloat_standalone_msg and eff < soft:
                sub_prefix_steps.append({"systemMessage": {"systemMessage": bloat_standalone_msg}})
            if exp_streak_msg and eff < soft:
                sub_prefix_steps.append({"systemMessage": {"systemMessage": exp_streak_msg}})

            if not precliff_on and adv_160k > 0 and eff >= adv_160k and eff < soft and not st["advisory_160k_warned"]:
                con.execute(
                    "UPDATE conv_state SET advisory_160k_warned = 1, updated_at = ? WHERE cid = ?",
                    (int(time.time()), cid),
                )
                st["advisory_160k_warned"] = 1
                log_event({
                    "event": "subagent_160k_advisory",
                    "cid": cid[:12],
                    "tokens": eff,
                    "is_workflow_child": is_wf_child,
                    "gen_idx": last_gen,
                    "model": stats["model"],
                })
                msg_160k = (
                    f"[QuotaGuard Telemetry]: Context reached {eff:,} tokens (approaching 200k 2x tier). "
                    f"Prefer compact mcp_ace_graph(action='bundle'|'dossier'|'impact'), mcp_ace_read(mode='symbol'), and "
                    f"mcp_ace_exec tools; NEVER cut short required verification — full 512k remains unlocked."
                )
                return {"injectSteps": sub_prefix_steps + [{"systemMessage": {"systemMessage": msg_160k}}]}

            if eff < soft:
                return {"injectSteps": sub_prefix_steps} if sub_prefix_steps else {}

            if eff >= hard and not st["hard_warned"]:
                brake = 1 if cfg.get("subagent_hard_exploration_brake", True) else 0
                con.execute(
                    "UPDATE conv_state SET soft_warned = 1, hard_warned = 1, subagent_hard_brake = ?, "
                    "updated_at = ? WHERE cid = ?",
                    (brake, int(time.time()), cid),
                )
                log_event({
                    "event": "subagent_hard_brake_armed",
                    "cid": cid[:12],
                    "tokens": eff,
                    "hard": hard,
                    "is_workflow_child": is_wf_child,
                    "gen_idx": last_gen,
                    "model": stats["model"],
                })
                if is_wf_child == 1:
                    msg = (
                        f"[QuotaGuard SUBAGENT RUNAWAY BRAKE] Workflow child context reached {eff:,} tokens "
                        f"(approaching 512k compaction spiral). Exploratory tools (read_file, run_command, "
                        f"search_web, invoke_subagent, run_workflow) are now paused. Finalize any edits and "
                        f"immediately return your complete verified findings via the finish tool."
                    )
                else:
                    msg = (
                        f"[QuotaGuard SUBAGENT RUNAWAY BRAKE] Subagent context reached {eff:,} tokens "
                        f"(approaching 512k compaction spiral). Exploratory tools (read_file, run_command, "
                        f"search_web, invoke_subagent, run_workflow) are now paused. Finalize any edits and "
                        f"immediately report your complete verified findings via send_message/post_message."
                    )
                return {"injectSteps": sub_prefix_steps + [{"systemMessage": {"systemMessage": msg}}]}

            if not st["soft_warned"]:
                con.execute(
                    "UPDATE conv_state SET soft_warned = 1, updated_at = ? WHERE cid = ?",
                    (int(time.time()), cid),
                )
                log_event({
                    "event": "subagent_soft_wrapup",
                    "cid": cid[:12],
                    "tokens": eff,
                    "soft": soft,
                    "is_workflow_child": is_wf_child,
                    "gen_idx": last_gen,
                    "model": stats["model"],
                })
                if is_wf_child == 1:
                    msg = (
                        f"[QuotaGuard] Workflow child context reached {eff:,} tokens. Wrap up current verification "
                        f"without spawning broad new exploration loops and deliver your complete result via the finish tool soon."
                    )
                else:
                    msg = (
                        f"[QuotaGuard] Subagent context reached {eff:,} tokens. Wrap up current verification "
                        f"without spawning broad new exploration loops and deliver your complete report soon."
                    )
                return {"injectSteps": sub_prefix_steps + [{"systemMessage": {"systemMessage": msg}}]}

            if sub_prefix_steps:
                return {"injectSteps": sub_prefix_steps}
            return {}

    # Run Admin Mode / UltraCode fused delta context OUTSIDE db_tx(write=True) to prevent SQLite self-lock!
    if admin_pre_inv_eligible or uc_pre_inv_eligible:
        sys_text = ""
        if admin_pre_inv_eligible and uc_pre_inv_eligible:
            aa = _get_ace_admin()
            uc = _get_ace_ultracode()
            if aa is not None and hasattr(aa, "format_fused_pre_invocation"):
                fres = aa.format_fused_pre_invocation(
                    cid, payload, cfg, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                )
                if fres.get("inject") and fres.get("text"):
                    sys_text = str(fres["text"])
            elif uc is not None:
                ares = (
                    aa.format_pre_invocation_context(
                        cid, payload, cfg, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                    )
                    if aa is not None
                    else None
                )
                ures = uc.format_ultracode_pre_invocation(
                    cid, payload, cfg, admin_context=ares, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                )
                if ures.get("inject") and ures.get("text"):
                    sys_text = str(ures["text"])
                elif isinstance(ares, dict) and ares.get("inject") and ares.get("text"):
                    sys_text = str(ares["text"])
        elif admin_pre_inv_eligible:
            aa = _get_ace_admin()
            if aa is not None:
                ares = aa.format_pre_invocation_context(
                    cid, payload, cfg, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                )
                if ares.get("inject") and ares.get("text"):
                    sys_text = str(ares["text"])
        elif uc_pre_inv_eligible:
            uc = _get_ace_ultracode()
            if uc is not None:
                ures = uc.format_ultracode_pre_invocation(
                    cid, payload, cfg, admin_context=None, state_db=str(STATE_DB), ace_db=str(ACE_STATE_DB)
                )
                if ures.get("inject") and ures.get("text"):
                    sys_text = str(ures["text"])
        if sys_text:
            steps_out = list(hook_result.get("injectSteps") or [])
            steps_out.append({"systemMessage": {"systemMessage": sys_text}})
            hook_result = {"injectSteps": steps_out}

    return hook_result


# ---------------------------------------------------------------------------
# Pillar 1: PostInvocation Zero-Waste Auto-Park Engine (P1 + Tightened P2)
# ---------------------------------------------------------------------------

def _read_latest_turn_from_transcript(tp: Path) -> tuple[int, list[dict[str, Any]], bool]:
    """
    Return (pr_step_idx, tool_calls, had_transcript_error_after_pr).
    Scans tail 512 KiB of transcript.jsonl.
    """
    try:
        sz = tp.stat().st_size
        if sz <= 0:
            return -1, [], False
        read_b = min(sz, 524288)
        with open(tp, "rb") as f:
            f.seek(sz - read_b)
            lines = f.read().decode("utf-8", errors="replace").splitlines()
        parsed: list[dict[str, Any]] = []
        for raw in lines:
            if not raw.startswith("{"):
                continue
            try:
                parsed.append(json.loads(raw))
            except Exception:
                continue
        pr_pos = -1
        for i in range(len(parsed) - 1, -1, -1):
            if parsed[i].get("type") == "PLANNER_RESPONSE":
                pr_pos = i
                break
        if pr_pos < 0:
            return -1, [], False
        pr = parsed[pr_pos]
        pr_step = int(pr.get("step_index", -1))
        tool_calls = pr.get("tool_calls") or []
        had_err = False
        for post in parsed[pr_pos + 1:]:
            if int(post.get("step_index", -1)) <= pr_step:
                continue
            st_s = str(post.get("status") or "").upper()
            if st_s in ("ERROR", "CANCELED") or post.get("error"):
                had_err = True
                break
        return pr_step, tool_calls, had_err
    except Exception:
        return -1, [], False


def _read_full_turn_tool_calls(cid: str, transcript_path: str, pr_step: int) -> list[dict[str, Any]] | None:
    """Read untruncated tool_calls for pr_step from transcript_full.jsonl (tail 2 MiB)."""
    tp_full = _find_transcript_path(cid, transcript_path, full=True)
    if tp_full is None:
        return None
    try:
        sz = tp_full.stat().st_size
        if sz <= 0:
            return None
        read_b = min(sz, 2 * 1024 * 1024)
        with open(tp_full, "rb") as f:
            f.seek(sz - read_b)
            lines = f.read().decode("utf-8", errors="replace").splitlines()
        for raw in reversed(lines):
            if not raw.startswith("{"):
                continue
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            if obj.get("type") == "PLANNER_RESPONSE" and int(obj.get("step_index", -1)) == pr_step:
                tcs = obj.get("tool_calls")
                return tcs if isinstance(tcs, list) else None
    except Exception:
        return None
    return None


def _query_db_steps_after(cid: str, transcript_path: str, pr_step: int) -> tuple[bool, bool, int]:
    """
    Query authoritative conversations/<cid>.db `steps` table (written synchronously
    BEFORE stepPostInvocation even for status=2 RUNNING steps skipped by transcriptLogDecorator!).
    Returns (db_ok, had_error_or_cancel_or_followup, bg_running_rc_count).
    """
    db_path = find_conversation_db(cid, transcript_path)
    if not db_path:
        return False, False, 0
    con = None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.5)
        rows = con.execute(
            "SELECT idx, step_type, status, length(error_details), length(task_details), "
            "CASE WHEN step_type = 132 AND status = 2 AND length(step_payload) <= 262144 "
            "THEN instr(step_payload, CAST('Tool is running as a background task' AS BLOB)) > 0 ELSE 0 END "
            "FROM steps WHERE idx > ? ORDER BY idx ASC",
            (pr_step,),
        ).fetchall()
        had_abort = False
        bg_rc = 0
        for _, stype, status, err_len, task_len, has_payload_bg in rows:
            st_i = int(status or 0)
            tp_i = int(stype or 0)
            # Abort park on errors/cancellations (4=INVALID, 7=ERROR; NOTE: 3=DONE in Antigravity 2.36.0!)
            # OR unread follow-up USER_INPUT(14)/SYSTEM_MESSAGE(10)!
            if st_i in (4, 7) or (err_len is not None and int(err_len) > 0) or tp_i in (10, 14):
                had_abort = True
                continue
            if tp_i == 132 and st_i == 2:
                has_bg_marker = (task_len is not None and int(task_len) > 0) or bool(has_payload_bg)
                if has_bg_marker:
                    bg_rc += 1
        return True, had_abort, bg_rc
    except Exception:
        return False, False, 0
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def _eval_post_invocation_fallback(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Admin Mode §4.5D PostInvocation compatibility fallback (fires ONLY when explicitly enabled)."""
    autonomy_cfg = cfg.get("autonomy") or {}
    if autonomy_cfg.get("mode") == "admin" and bool(autonomy_cfg.get("post_invocation_fallback", False)):
        sres = handle_stop(payload, cfg)
        if sres.get("decision") == "continue" and sres.get("reason"):
            return {
                "terminationBehavior": "force_continue",
                "injectSteps": [{"systemMessage": {"systemMessage": str(sres["reason"])}}],
            }
    return {}


def _handle_post_invocation_autopark(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    cid = str(payload.get("conversationId") or "")
    transcript_path = str(payload.get("transcriptPath") or "")
    last_user_input = str(payload.get("lastUserInput") or "")
    if not cid or cid in (cfg.get("skip_cids") or []):
        return {}

    ov = _resolve_override(cfg, cid, last_user_input, transcript_path)
    allow_p1 = bool(ov.get("auto_park_child_send_message", cfg.get("auto_park_child_send_message", True)))
    allow_p2 = bool(ov.get("auto_park_bg_run_command", cfg.get("auto_park_bg_run_command", True)))
    if not allow_p1 and not allow_p2:
        return {}

    parent_cid = _extract_parent_cid(cid, payload, transcript_path)
    if _is_swarm_worker(cid, parent_cid, transcript_path):
        return {}  # Never interfere with nativeswarm.NewParkGuardStopHook

    tp = _find_transcript_path(cid, transcript_path)
    if tp is None:
        return {}
    pr_step, tool_calls, had_tr_err = _read_latest_turn_from_transcript(tp)
    if pr_step < 0 or not tool_calls or had_tr_err:
        return {}

    tc_names = [str(tc.get("name") or "") for tc in tool_calls]
    has_send = "send_message" in tc_names
    has_rc = "run_command" in tc_names
    if not has_send and not has_rc:
        return {}

    # Check fire-once guard before querying conversation DB
    with db_tx(write=False) as con:
        if con.execute(
            "SELECT 1 FROM parked_steps WHERE cid = ? AND pr_step = ?", (cid, pr_step)
        ).fetchone() is not None:
            return {}

    db_ok, had_db_err, bg_rc_cnt = _query_db_steps_after(cid, transcript_path, pr_step)
    if had_db_err:
        return {}

    # Trigger P1: Non-swarm child subagent delivered final send_message to its exact parent
    # (Also permits co-issued write_file/edit_file + send_message in the same final turn, eliminating post-write echo!)
    if (
        allow_p1
        and has_send
        and parent_cid
        and all(n in ({"send_message", "write_file", "edit_file"} | PASSIVE_UI_TOOLS) for n in tc_names)
    ):
        min_chars = int(ov.get("auto_park_min_send_chars", cfg.get("auto_park_min_send_chars", 200)))
        send_calls = [tc for tc in tool_calls if tc.get("name") == "send_message"]
        # Live P0 fix: compact transcript.jsonl truncates ~79% of send_message payloads at 2 KB with
        # unclosed quotes + '<truncated N bytes>'. Resolve full untruncated payload from transcript_full.jsonl
        # or FAIL CLOSED if truncated and full transcript is unavailable!
        needs_full = any(
            isinstance((sc.get("args") or {}).get("Message"), str)
            and (
                TRUNCATED_TAIL_RE.search(str((sc.get("args") or {}).get("Message") or ""))
                or (
                    str((sc.get("args") or {}).get("Message") or "").startswith('"')
                    and not str((sc.get("args") or {}).get("Message") or "").endswith('"')
                )
            )
            for sc in send_calls
        )
        if needs_full:
            full_tcs = _read_full_turn_tool_calls(cid, transcript_path, pr_step)
            if full_tcs is None:
                return {}
            send_calls = [tc for tc in full_tcs if tc.get("name") == "send_message"]
            if not send_calls:
                return {}

        all_to_parent = True
        has_substantive_report = False
        any_continuation_or_trunc = False
        for sc in send_calls:
            raw_a = sc.get("args") or {}
            rec = str(_decode_tc_arg(raw_a.get("Recipient")) or "").strip()
            msg = str(_decode_tc_arg(raw_a.get("Message")) or "")
            if rec != parent_cid:
                all_to_parent = False
                break
            msg_s = msg.strip()
            if TRUNCATED_TAIL_RE.search(msg_s):
                any_continuation_or_trunc = True
                break
            tail_s = msg_s[-160:]
            if MID_TASK_CONTINUATION_RE.search(tail_s):
                any_continuation_or_trunc = True
                break
            if len(msg_s) >= min_chars:
                has_substantive_report = True
        if all_to_parent and has_substantive_report and not any_continuation_or_trunc:
            with db_tx(write=True) as con:
                cur = con.execute(
                    "INSERT OR IGNORE INTO parked_steps(cid, pr_step, reason, ts) VALUES(?, ?, ?, ?)",
                    (cid, pr_step, "child_send_message", int(time.time())),
                )
                if cur.rowcount == 0:
                    return {}
            log_event({
                "event": "auto_park_child_send_message",
                "cid": cid[:12],
                "parent": parent_cid[:12],
                "pr_step": pr_step,
            })
            return {"terminationBehavior": "terminate"}

    # Trigger P2: Tightened async background run_command (authoritative SQLite status==2 RUNNING!)
    if (
        allow_p2
        and has_rc
        and db_ok
        and all(n in ({"run_command"} | PASSIVE_UI_TOOLS) for n in tc_names)
    ):
        rc_calls = [tc for tc in tool_calls if tc.get("name") == "run_command"]
        if bg_rc_cnt >= len(rc_calls) and len(rc_calls) >= 1:
            safe_to_park = True
            for rc in rc_calls:
                raw_a = rc.get("args") or {}
                is_daemon_v = _decode_tc_arg(raw_a.get("IsDaemon"))
                is_daemon = (is_daemon_v is True) or (str(is_daemon_v).strip().lower() == "true")
                wait_ms_v = _decode_tc_arg(raw_a.get("WaitMsBeforeAsync"))
                try:
                    wait_ms = int(wait_ms_v) if wait_ms_v is not None else 0
                except Exception:
                    wait_ms = 0
                cmd = str(_decode_tc_arg(raw_a.get("CommandLine")) or "")
                if is_daemon or wait_ms < 5000 or BG_SERVER_WATCHER_DENY_RE.search(cmd):
                    safe_to_park = False
                    break
            if safe_to_park:
                with db_tx(write=True) as con:
                    cur = con.execute(
                        "INSERT OR IGNORE INTO parked_steps(cid, pr_step, reason, ts) VALUES(?, ?, ?, ?)",
                        (cid, pr_step, "bg_run_command", int(time.time())),
                    )
                    if cur.rowcount == 0:
                        return {}
                log_event({
                    "event": "auto_park_bg_run_command",
                    "cid": cid[:12],
                    "pr_step": pr_step,
                    "bg_tasks": bg_rc_cnt,
                })
                return {"terminationBehavior": "terminate"}

    return {}


def handle_post_invocation(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    res = _handle_post_invocation_autopark(payload, cfg)
    if res:
        return res
    return _eval_post_invocation_fallback(payload, cfg)


def handle_stop(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Official Antigravity Unified Stop hook — zero OFF overhead, Admin anti-stall/Verify Gate + UltraCode Blind-Spot Audit."""
    autonomy_cfg = cfg.get("autonomy") or {}
    uc_cfg = cfg.get("ultracode") or {}
    is_admin = (autonomy_cfg.get("mode") == "admin")
    is_uc = bool(uc_cfg.get("enabled", False))
    if not is_admin and not is_uc:
        return {}

    cid = str(payload.get("conversationId") or payload.get("conversation_id") or payload.get("cid") or "").strip()
    if not cid or cid in (cfg.get("skip_cids") or []):
        return {}
    transcript_path = str(payload.get("transcriptPath") or payload.get("transcript_path") or "")
    last_user_input = str(payload.get("lastUserInput") or payload.get("last_user_input") or "")

    parent_cid = _extract_parent_cid(cid, payload, transcript_path)
    is_swarm = bool(
        payload.get("isSwarmWorker")
        or payload.get("is_swarm_worker")
        or _is_swarm_worker(cid, parent_cid, transcript_path)
    )
    head_l0 = _read_transcript_line0(cid, transcript_path, max_bytes=8192)
    if head_l0:
        head_low = head_l0.lower()
        if not is_swarm and ("<swarm_worker>" in head_low or "one agent in a swarm" in head_low or "[swarm]" in head_low):
            is_swarm = True
    is_sub = bool(
        payload.get("isSubagent")
        or payload.get("is_subagent")
        or bool(parent_cid and parent_cid != cid)
        or (bool(head_l0) and "sender=" in head_l0)
        or _detect_is_subagent(cid, transcript_path, last_user_input, missing_fallback_to_lui=False)
    )
    # Match native C++20 Stop check on conv_state subagent/workflow/RO flags (read-only if DB exists)
    if not is_sub and not is_swarm and STATE_DB.is_file():
        try:
            with db_tx(write=False) as con:
                row = con.execute(
                    "SELECT is_workflow_child, caller_is_ro, cached_is_root FROM conv_state WHERE cid = ?",
                    (cid,),
                ).fetchone()
                if row is not None and (int(row[0]) == 1 or int(row[1]) == 1 or int(row[2]) == 0):
                    is_sub = True
        except Exception:
            pass
    # P1-5: Strip fenced (``` / ~~~) and inline (`...`) code spans before checking [ULTRACODE_COMPLETE] / [ULTRACODE_BLOCKED:
    def _strip_md_code_spans(txt: str) -> str:
        s = re.sub(r"```[\s\S]*?(?:```|$)", " ", txt)
        s = re.sub(r"~~~[\s\S]*?(?:~~~|$)", " ", s)
        s = re.sub(r"`[^`\r\n]*`", " ", s)
        return s

    uc_complete_or_blocked_exempt = False
    if is_uc and not is_admin:
        asst_txt = ""
        for _ak in (
            "lastAssistantResponse", "assistantResponse", "responseText",
            "last_assistant_response", "lastAssistantMessage", "lastResponse",
            "response", "text",
        ):
            _av = payload.get(_ak)
            if isinstance(_av, str) and _av:
                asst_txt = _av
                break
        if not asst_txt and transcript_path:
            try:
                _tp = _find_transcript_path(cid, transcript_path)
                if _tp is not None and _tp.is_file():
                    _sz = _tp.stat().st_size
                    if _sz > 0:
                        with open(_tp, "rb") as _fh:
                            _fh.seek(max(0, _sz - 65536))
                            for _ln in reversed(_fh.read().decode("utf-8", errors="replace").splitlines()):
                                if not _ln.startswith("{"):
                                    continue
                                try:
                                    _obj = json.loads(_ln)
                                except Exception:
                                    continue
                                if isinstance(_obj, dict) and _obj.get("type") == "PLANNER_RESPONSE":
                                    for _rk in ("modified_response", "response", "text", "content", "message"):
                                        _rv = _obj.get(_rk)
                                        if isinstance(_rv, str) and _rv:
                                            asst_txt = _rv
                                            break
                                    break
            except Exception:
                pass
        if asst_txt:
            _prose_low = _strip_md_code_spans(asst_txt).lower()
            if "[ultracode_complete]" in _prose_low or "[ultracode_blocked:" in _prose_low:
                uc_complete_or_blocked_exempt = True

    if is_admin and not is_uc:
        aa = _get_ace_admin()
        if aa is None:
            return {}
        return aa.evaluate_stop_hook(
            payload,
            cfg,
            state_db=str(STATE_DB),
            ace_db=str(ACE_STATE_DB),
            is_swarm_worker=is_swarm,
            is_subagent=is_sub,
        )
    if is_uc and not is_admin and uc_complete_or_blocked_exempt:
        return {}
    if is_admin and is_uc:
        # P1-4 + P1-5: Always route combined Admin+UltraCode Stop through evaluate_unified_stop
        # so combined continuation cap <= 2 is enforced BEFORE Priority 1 Admin and code spans are stripped!
        aa = _get_ace_admin()
        if aa is not None and hasattr(aa, "evaluate_unified_stop"):
            return aa.evaluate_unified_stop(
                payload,
                cfg,
                state_db=str(STATE_DB),
                ace_db=str(ACE_STATE_DB),
                is_swarm_worker=is_swarm,
                is_subagent=is_sub,
            )
        # Defensive fallback if evaluate_unified_stop is unavailable: enforce combined cap <= 2 across both DBs
        _adm_n = 0
        _uc_a = 0
        for _dbp in (STATE_DB, ACE_STATE_DB):
            if not _dbp.is_file():
                continue
            try:
                _c = sqlite3.connect(str(_dbp), timeout=5.0)
                try:
                    _ar = _c.execute("SELECT auto_nudge_count FROM admin_sessions WHERE cid = ?", (cid,)).fetchone()
                    if _ar:
                        _adm_n = max(_adm_n, int(_ar[0] or 0))
                    try:
                        _ur = _c.execute("SELECT blind_spot_audit_count FROM ultracode_sessions WHERE cid = ?", (cid,)).fetchone()
                        if _ur:
                            _uc_a = max(_uc_a, int(_ur[0] or 0))
                    except sqlite3.OperationalError:
                        pass
                finally:
                    _c.close()
            except Exception:
                pass
        if (_adm_n + _uc_a) >= 2:
            return {}
        admin_dec = (
            aa.evaluate_stop_hook(
                payload,
                cfg,
                state_db=str(STATE_DB),
                ace_db=str(ACE_STATE_DB),
                is_swarm_worker=is_swarm,
                is_subagent=is_sub,
            )
            if aa is not None
            else {}
        )
        uc = _get_ace_ultracode()
        if uc is None:
            return admin_dec
        return uc.evaluate_ultracode_stop_audit(
            payload,
            cfg,
            admin_decision=(admin_dec if admin_dec else None),
            state_db=str(STATE_DB),
            ace_db=str(ACE_STATE_DB),
            is_swarm_worker=is_swarm,
            is_subagent=is_sub,
        )
    # UltraCode-only Stop Blind-Spot Audit
    uc = _get_ace_ultracode()
    if uc is None:
        return {}
    return uc.evaluate_ultracode_stop_audit(
        payload,
        cfg,
        admin_decision=None,
        state_db=str(STATE_DB),
        ace_db=str(ACE_STATE_DB),
        is_swarm_worker=is_swarm,
        is_subagent=is_sub,
    )


def handle_post_tool_use(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Pure-Python PostToolUse Admin + UltraCode piggyback (needs_verify, edited_files_count, SHA-256 A->B->A oscillation)."""
    autonomy_cfg = cfg.get("autonomy") or {}
    uc_cfg = cfg.get("ultracode") or {}
    is_admin = (autonomy_cfg.get("mode") == "admin")
    is_uc_thrash = bool(uc_cfg.get("enabled", False)) and bool(uc_cfg.get("anti_thrash_enabled", True))
    if not is_admin and not is_uc_thrash:
        return {}
    cid = str(payload.get("conversationId") or payload.get("conversation_id") or "").strip()
    root_cid = str(payload.get("rootConversationId") or payload.get("root_conversation_id") or "").strip()
    if not cid or (root_cid and root_cid != cid):
        return {}
    err_val = payload.get("error")
    tc = payload.get("toolCall") or {}
    tname = str(tc.get("name") or "")
    targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    step_idx = 0
    for sk in ("stepIdx", "stepIndex", "turnStep", "step_index"):
        if payload.get(sk) is not None:
            try:
                step_idx = int(payload.get(sk))
                break
            except Exception:
                pass
    roots = autonomy_cfg.get("authorized_roots") or []
    ws_paths_post = payload.get("workspacePaths") or payload.get("workspace_paths") or []
    ws_first_post = str(ws_paths_post[0]).strip() if isinstance(ws_paths_post, list) and ws_paths_post else ""
    repo_r = str(roots[0]).strip() if roots else ws_first_post
    if err_val:
        err_s = str(err_val)[:240]
        esig = hashlib.sha256((err_s or "edit_error").encode("utf-8", errors="replace")).hexdigest()[:16]
        if is_admin:
            aa = _get_ace_admin()
            if aa is not None:
                aa.evaluate_recovery(
                    cid,
                    repo_root=repo_r,
                    error_sig=esig,
                    error_kind="post_tool_error",
                    error_excerpt=err_s,
                    config_path=str(CONFIG_PATH),
                    state_db=str(STATE_DB),
                    ace_db=str(ACE_STATE_DB),
                )
        if is_uc_thrash:
            uc = _get_ace_ultracode()
            if uc is not None:
                uc.detect_thrash_or_oscillation(
                    cid,
                    event_type="error",
                    error_sig=esig,
                    turn_step=step_idx,
                    repo_root=repo_r,
                    config_path=str(CONFIG_PATH),
                    state_db=str(STATE_DB),
                    ace_db=str(ACE_STATE_DB),
                )
        return {}
    if tname in ("", "edit_file", "write_file"):
        if is_admin:
            now = int(time.time())
            epoch = int(autonomy_cfg.get("contract_epoch", 1))
            sql_up = (
                "INSERT INTO admin_sessions("
                "cid, root_cid, repo_root, contract_epoch, phase, needs_verify, edited_files_count, created_at, updated_at"
                ") VALUES(?, ?, ?, ?, 'EXECUTE', 1, 1, ?, ?) "
                "ON CONFLICT(cid) DO UPDATE SET "
                "phase = 'EXECUTE', needs_verify = 1, "
                "edited_files_count = admin_sessions.edited_files_count + 1, "
                "contract_epoch = excluded.contract_epoch, updated_at = excluded.updated_at"
            )
            params = (cid, root_cid or cid, repo_r, epoch, now, now)
            with db_tx(write=True) as con:
                con.execute(sql_up, params)
            # Dual-store mirror to durable ace_state.db when present (P2-3)
            if ACE_STATE_DB.is_file() and os.path.normcase(os.path.abspath(str(ACE_STATE_DB))) != os.path.normcase(os.path.abspath(str(STATE_DB))):
                try:
                    acon = sqlite3.connect(str(ACE_STATE_DB), timeout=10.0)
                    try:
                        acon.execute("PRAGMA busy_timeout=10000")
                        acon.execute("BEGIN IMMEDIATE")
                        acon.execute(sql_up, params)
                        acon.execute("COMMIT")
                    finally:
                        acon.close()
                except Exception:
                    pass
        if is_uc_thrash:
            fpath = str(targs.get("Path") or targs.get("path") or targs.get("TargetFile") or "").strip()
            if fpath:
                eff_fpath = os.path.join(repo_r, fpath) if (repo_r and not os.path.isabs(fpath)) else fpath
                norm_p = os.path.normcase(os.path.abspath(eff_fpath))
                fsha16 = ""
                try:
                    fp_obj = Path(eff_fpath)
                    if fp_obj.is_file() and fp_obj.stat().st_size <= 2 * 1024 * 1024:
                        fsha16 = hashlib.sha256(fp_obj.read_bytes()).hexdigest()[:16]
                except OSError:
                    pass
                uc = _get_ace_ultracode()
                if uc is not None:
                    uc.detect_thrash_or_oscillation(
                        cid,
                        event_type="edit",
                        norm_path=norm_p,
                        file_sha256_16=fsha16,
                        turn_step=step_idx,
                        repo_root=repo_r,
                        config_path=str(CONFIG_PATH),
                        state_db=str(STATE_DB),
                        ace_db=str(ACE_STATE_DB),
                    )
    return {}


# ---------------------------------------------------------------------------
# Zero-Downgrade Precision Subagent & Swarm Routing Helpers
# ---------------------------------------------------------------------------

def _lookup_defined_subagent(
    con: sqlite3.Connection, cid: str, tname: str, transcript_path: str
) -> dict[str, Any] | None:
    row = con.execute(
        "SELECT enable_write_tools, desc_text FROM defined_subagents WHERE cid = ? AND name = ?",
        (cid, tname),
    ).fetchone()
    if row is not None:
        return {"enable_write_tools": bool(row[0]), "desc_text": str(row[1])}

    candidates: list[tuple[Path, int]] = []
    tp_compact = _find_transcript_path(cid, transcript_path, full=False)
    tp_full = _find_transcript_path(cid, transcript_path, full=True)
    if tp_compact is not None:
        candidates.append((tp_compact, 48 * 1024 * 1024))
    if tp_full is not None and tp_full != tp_compact:
        candidates.append((tp_full, 32 * 1024 * 1024))

    for tp, max_sz in candidates:
        try:
            if tp.stat().st_size > max_sz:
                continue
            found_meta = None
            with open(tp, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if '"define_subagent"' not in line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    for tc in (obj.get("tool_calls") or []):
                        if tc.get("name") != "define_subagent":
                            continue
                        raw_a = tc.get("args") or {}
                        nm = str(_decode_tc_arg(raw_a.get("Name")) or "")
                        if nm.strip().lower() != tname:
                            continue
                        ewt_raw = _decode_tc_arg(raw_a.get("EnableWriteTools"))
                        ewt = (ewt_raw is True) or (str(ewt_raw).strip().lower() == "true")
                        parts = []
                        for k in ("Description", "SystemPrompt"):
                            v = str(_decode_tc_arg(raw_a.get(k)) or "")
                            if v:
                                parts.append(v[:1500])
                        found_meta = {"enable_write_tools": ewt, "desc_text": "\n".join(parts)[:3000]}
            if found_meta is not None:
                con.execute(
                    "INSERT OR REPLACE INTO defined_subagents(cid, name, enable_write_tools, desc_text, updated_at) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (cid, tname, 1 if found_meta["enable_write_tools"] else 0, found_meta["desc_text"], int(time.time())),
                )
                return found_meta
        except Exception:
            continue
    return None


def _should_route_subagent_to_flash(
    args: dict[str, Any], def_meta: dict[str, Any] | None = None
) -> tuple[bool, str]:
    """
    Zero-downgrade precedence (0/575 FP downgrades on historical replay):
      1. Explicit non-'inherit' Model -> KEEP
      2. TypeName == 'image-generator' -> KEEP
      3. EXPLICIT_FULL_MODEL_RE -> KEEP
      4. Built-in TypeName == 'browser' -> FLASH
      5. HIGH_JUDGMENT_KEEP_RE across TypeName/Role/Prompt/Definition -> KEEP (STRICTLY BEFORE research!)
      6. WRITER_ROLE_RE or ACTIVE_WRITE_INTENT_RE (post-negation) -> KEEP
      7. TypeName == 'research' -> FLASH ONLY if MECHANICAL_RO_RE on Role/Prompt AND len(Prompt) < 1200; else KEEP!
      8. MECHANICAL_RO_RE on TypeName/Role (for 'self', also requires EXPLICIT_RO_PROMPT_RE) -> FLASH
      9. Default -> KEEP
    """
    model = str(args.get("Model") or "").strip().lower()
    if model and model != "inherit":
        return False, "explicit_model"

    tname = str(args.get("TypeName") or "").strip().lower()
    if tname == "image-generator":
        return False, "keep_image_generator"

    role = str(args.get("Role") or "")
    prompt = str(args.get("Prompt") or "")
    def_desc = str((def_meta or {}).get("desc_text") or "")
    combined = f"{tname}\n{role}\n{prompt}"
    combined_with_def = f"{combined}\n{def_desc}" if def_desc else combined

    if EXPLICIT_FULL_MODEL_RE.search(combined_with_def):
        return False, "explicit_full_requested"

    if tname == "browser":
        return True, "builtin_browser"

    if HIGH_JUDGMENT_KEEP_RE.search(combined_with_def):
        return False, "high_judgment_keep"

    sanitized_role = NEGATED_WRITE_RE.sub("", role)
    sanitized_prompt = NEGATED_WRITE_RE.sub("", prompt)
    if WRITER_ROLE_RE.search(sanitized_role) or ACTIVE_WRITE_INTENT_RE.search(sanitized_prompt):
        return False, "active_write_intent"

    if tname == "research":
        role_prompt = f"{role}\n{prompt}"
        if STRICT_MECHANICAL_RESEARCH_RE.search(role_prompt) and len(prompt) <= 800:
            return True, "builtin_research_mechanical"
        return False, "keep_research_default"

    if tname != "self" and (MECHANICAL_RO_RE.search(tname) or MECHANICAL_RO_RE.search(role)):
        return True, "mechanical_readonly"

    if tname == "self" and MECHANICAL_RO_RE.search(role) and EXPLICIT_RO_PROMPT_RE.search(prompt):
        return True, "self_mechanical_readonly"

    return False, "keep_inherit"


def _should_route_or_warn_swarm_add(args: dict[str, Any]) -> bool:
    if str(args.get("action") or "").strip().lower() != "add":
        return False
    if str(args.get("model") or "").strip():
        return False
    name = str(args.get("name") or "")
    brief = str(args.get("brief") or "")
    combined = f"{name}\n{brief}"
    if EXPLICIT_FULL_MODEL_RE.search(combined) or HIGH_JUDGMENT_KEEP_RE.search(combined):
        return False
    sanitized = NEGATED_WRITE_RE.sub("", combined)
    if WRITER_ROLE_RE.search(sanitized) or ACTIVE_WRITE_INTENT_RE.search(sanitized):
        return False
    wname = name.strip().lower()
    if wname in ("monitor", "narrator"):
        return True
    return bool(MECHANICAL_RO_RE.search(name) or (MECHANICAL_RO_RE.search(brief) and EXPLICIT_RO_PROMPT_RE.search(brief)))


def _find_last_intervening_edit_step(
    cid: str, transcript_path: str, min_step_idx: int
) -> int:
    """Return latest step_index > min_step_idx containing edit_file/write_file/USER_INPUT, or -1."""
    tp = _find_transcript_path(cid, transcript_path)
    if tp is None:
        return -1
    try:
        sz = tp.stat().st_size
        read_b = min(sz, 131072)
        with open(tp, "rb") as f:
            f.seek(sz - read_b)
            lines = f.read().decode("utf-8", errors="replace").splitlines()
        for raw in reversed(lines):
            if not raw.startswith("{"):
                continue
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            sidx = int(obj.get("step_index", -1))
            if min_step_idx >= 0 and sidx <= min_step_idx:
                break
            t = str(obj.get("type") or "")
            if t == "USER_INPUT":
                return sidx if sidx >= 0 else 0
            if t == "PLANNER_RESPONSE":
                for tc in (obj.get("tool_calls") or []):
                    if tc.get("name") in ("edit_file", "write_file"):
                        return sidx if sidx >= 0 else 0
    except Exception:
        return -1
    return -1


def _interval_overlap_ratio(req_s: int, req_e: int, covered: list[tuple[int, int]]) -> float:
    req_len = max(1, req_e - req_s + 1)
    segs: list[tuple[int, int]] = []
    for a, b in covered:
        lo = max(req_s, a)
        hi = min(req_e, b)
        if hi >= lo:
            segs.append((lo, hi))
    if not segs:
        return 0.0
    segs.sort()
    merged_len = 0
    cur_lo, cur_hi = segs[0]
    for lo, hi in segs[1:]:
        if lo <= cur_hi + 1:
            cur_hi = max(cur_hi, hi)
        else:
            merged_len += cur_hi - cur_lo + 1
            cur_lo, cur_hi = lo, hi
    merged_len += cur_hi - cur_lo + 1
    return merged_len / float(req_len)


def _effective_end_line_46k(fpath: str, req_s: int, req_e: int, max_bytes: int = 46080) -> int:
    """
    Antigravity's read_file caps responses at 800 lines OR 46,080 bytes.
    For wide-line files >46 KB, return the exact last line that fits in 46,080 bytes
    starting at req_s so subsequent pagination never falsely overlaps unread lines.
    """
    try:
        acc = 0
        last_loaded = req_s
        with open(fpath, "rb") as f:
            for idx, line_b in enumerate(f, 1):
                if idx < req_s:
                    continue
                if idx > req_e:
                    break
                # Account for Antigravity's "<idx>: " line prefix (~6 bytes)
                acc += len(line_b) + 6
                if acc > max_bytes and idx > req_s:
                    return idx - 1
                last_loaded = idx
        return max(req_s, last_loaded)
    except Exception:
        return req_e


def _fast_count_lines(fpath: str, fsize: int) -> int:
    try:
        if fsize > 4 * 1024 * 1024:
            # Extrapolate from first 128 KiB so multi-megabyte files stay <1ms
            with open(fpath, "rb") as f:
                sample = f.read(131072)
            nl = sample.count(b"\n")
            return max(nl, int(nl * (fsize / max(1, len(sample))))) + 1
        with open(fpath, "rb") as f:
            return f.read().count(b"\n") + 1
    except Exception:
        return 0


# ---------------------------------------------------------------------------
# PreToolUse Handler
# ---------------------------------------------------------------------------

def handle_pre_tool_use(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    cid = str(payload.get("conversationId") or "")
    transcript_path = str(payload.get("transcriptPath") or "")
    last_user_input = str(payload.get("lastUserInput") or "")
    step_idx = int(payload.get("stepIdx", -1)) if payload.get("stepIdx") is not None else -1

    tc = payload.get("toolCall") or {}
    tname = str(tc.get("name") or "")
    args = tc.get("args") or {}
    if not isinstance(args, dict):
        args = {}

    # Unwrap lazy-routed call_mcp_tool(ServerName="ace", ToolName="admin"|"admin_ui_action"|"ultracode"|"ultracode_ui_action"|"exec"|"vm")
    eff_tname = tname
    eff_args = args
    if tname == "call_mcp_tool":
        _srv = str(args.get("ServerName") or args.get("server_name") or "").strip().lower()
        _sub_t = str(args.get("ToolName") or args.get("tool_name") or "").strip().lower()
        if _srv == "ace" and _sub_t in (
            "admin", "admin_ui_action", "ultracode", "ultracode_ui_action",
            "exec", "vm", "mcp_ace_exec", "mcp_ace_vm",
        ):
            eff_tname = _sub_t if _sub_t.startswith("mcp_ace_") else ("mcp_ace_" + _sub_t)
            _sub_a = args.get("Arguments") if isinstance(args.get("Arguments"), dict) else args.get("arguments")
            eff_args = _sub_a if isinstance(_sub_a, dict) else {}

    # SEC-11E / SEC-12B: App-only UI actions MUST NEVER be invoked by model via PreToolUse (ALL 5 modes & both UC states)!
    if eff_tname in ("admin_ui_action", "mcp_ace_admin_ui_action", "ultracode_ui_action", "mcp_ace_ultracode_ui_action"):
        return {
            "decision": "deny",
            "reason": "SEC-11E/SEC-12B: App-only UI action cannot be invoked by model.",
        }

    # SEC-12B: UltraCode anti-self-toggle & cross-axis Local Permissions protection (ALWAYS active, 0 ace_ultracode import!)
    if eff_tname in ("mcp_ace_ultracode", "ultracode"):
        _FORBIDDEN_PERM_KEYS = frozenset({
            "mode",
            "autonomy",
            "autonomy_mode",
            "authorized_roots",
            "add_roots",
            "remove_roots",
            "protected_paths",
            "add_protected",
            "remove_protected",
            "forbid_os_elevation",
            "allow_local_git",
            "require_consent_for_external_push",
            "auto_checkpoint_enabled",
            "max_auto_recovery_attempts",
            "auto_verify_toolchain",
            "max_auto_nudges_per_turn",
            "checkpoint_retention_max",
            "checkpoint_max_bytes_mb",
        })
        _dicts_to_check = [eff_args]
        _nested_queue: list[tuple[dict[str, Any], int]] = []
        for _rk, _rv in eff_args.items():
            if isinstance(_rv, dict) and str(_rk).strip().lower() in ("policy", "policy_updates"):
                _nested_queue.append((_rv, 1))
        while _nested_queue:
            _cur_d, _cur_depth = _nested_queue.pop(0)
            _dicts_to_check.append(_cur_d)
            if _cur_depth < 4:
                for _nk, _nv in _cur_d.items():
                    if isinstance(_nv, dict):
                        _nested_queue.append((_nv, _cur_depth + 1))
        for _d in _dicts_to_check:
            for _k, _v in _d.items():
                if _v is None:
                    continue
                _kl = str(_k).strip().lower()
                if _kl == "never_elevate_permissions":
                    if _v is not True:
                        return {
                            "decision": "deny",
                            "reason": "SEC-12B: UltraCode cannot mutate Local Permissions or workspace scope.",
                        }
                    continue
                if _kl in _FORBIDDEN_PERM_KEYS:
                    return {
                        "decision": "deny",
                        "reason": "SEC-12B: UltraCode cannot mutate Local Permissions or workspace scope.",
                    }
        act_u = str(eff_args.get("action") or "status").strip().lower()
        if act_u in ("set_enabled", "enable", "disable", "on", "off", "set_policy", "set_config"):
            return {
                "decision": "force_ask",
                "reason": "SEC-12B: Model-initiated UltraCode toggle/policy change requires explicit user confirmation. Use the Control Panel UI or ultracode.bat.",
            }
        return {"decision": "allow"}

    # SEC-11E: Anti-Self-Elevation Gate (ALWAYS active in ALL 5 modes!)
    if eff_tname in ("mcp_ace_admin", "admin"):
        act_a = str(eff_args.get("action") or "status").strip().lower()
        tgt_mode = str(eff_args.get("mode") or "").strip().lower()
        if act_a == "set_scope":
            return {
                "decision": "force_ask",
                "reason": "SEC-11E: Model-initiated workspace scope changes require explicit user confirmation. Use the Admin Mode UI panel or CLI.",
            }
        if act_a in ("set_mode", "mode") and (tgt_mode in ("", "admin") or bool(eff_args.get("authorized_roots"))):
            return {
                "decision": "force_ask",
                "reason": "SEC-11E: Model-initiated Admin Mode activation or root widening requires explicit user confirmation. Use the Admin Mode UI panel or CLI.",
            }
        return {"decision": "allow"}

    # Admin Mode SEC-11A..11D fail-closed boundary enforcement (0 overhead when mode != admin!)
    # SEC-12A: UltraCode NEVER sets admin_auto_approve or relaxes SEC-11A..11E!
    admin_auto_approve = False
    is_admin_mode = ((cfg.get("autonomy") or {}).get("mode") == "admin")
    if is_admin_mode and eff_tname in ("edit_file", "write_file", "run_command", "mcp_ace_exec", "exec", "mcp_ace_vm", "vm"):
        aa = _get_ace_admin()
        if aa is not None:
            ws_paths_raw = payload.get("workspacePaths") or payload.get("workspace_paths") or []
            ws_paths = [str(p) for p in ws_paths_raw] if isinstance(ws_paths_raw, list) else None
            art_dir = str(payload.get("artifactDirectoryPath") or payload.get("artifact_directory_path") or "").strip()
            aa_tname = "mcp_ace_vm" if eff_tname == "vm" else ("mcp_ace_exec" if eff_tname == "exec" else eff_tname)
            ab = aa.validate_admin_boundary(
                aa_tname,
                eff_args,
                cfg,
                cid=cid,
                workspace_paths=ws_paths,
                artifact_dir=art_dir,
                state_db=str(STATE_DB),
                ace_db=str(ACE_STATE_DB),
            )
            ab_dec = str(ab.get("decision") or "allow")
            if ab_dec in ("deny", "force_ask"):
                return {"decision": ab_dec, "reason": str(ab.get("reason") or "SEC-11 policy")}
            if ab_dec == "auto_approve":
                admin_auto_approve = True

    # SEC-12C: Active UltraCode Workstream File-Ownership Collision Guard (0 DB queries & 0 imports when OFF!)
    uc_cfg = cfg.get("ultracode") or {}
    if bool(uc_cfg.get("enabled", False)) and bool(uc_cfg.get("workstream_lock_enforcement", True)):
        if eff_tname in ("edit_file", "write_file", "mcp_ace_exec", "exec", "mcp_ace_vm", "vm"):
            def _strip_win_ext_prefix(raw_p: str) -> str:
                s = str(raw_p or "").strip()
                for _ in range(8):
                    if (
                        len(s) >= 8
                        and s[0] in ("\\", "/")
                        and s[1] in ("\\", "/")
                        and s[2] in ("?", ".")
                        and s[3] in ("\\", "/")
                        and s[4:7].lower() == "unc"
                        and s[7] in ("\\", "/")
                    ):
                        return "\\\\" + s[8:]
                    if (
                        len(s) >= 4
                        and s[0] in ("\\", "/")
                        and s[1] in ("\\", "/")
                        and s[2] in ("?", ".")
                        and s[3] in ("\\", "/")
                    ):
                        s = s[4:]
                        continue
                    break
                return s

            ws_paths_raw = payload.get("workspacePaths") or payload.get("workspace_paths") or []
            ws_first = _strip_win_ext_prefix(str(ws_paths_raw[0]).strip()) if isinstance(ws_paths_raw, list) and ws_paths_raw else ""
            base_root = ws_first

            def _resolve_sec12c_target(raw_p: str, b_root: str) -> str:
                s = _strip_win_ext_prefix(raw_p)
                if not s:
                    return ""
                br = _strip_win_ext_prefix(b_root)
                if os.path.isabs(s):
                    return os.path.abspath(s)
                if br:
                    return os.path.abspath(os.path.join(br, s))
                np = posixpath.normpath(s.replace("\\", "/"))
                return "" if np == "." else np

            uc_targets: list[str] = []
            if eff_tname in ("edit_file", "write_file"):
                tp_s = str(eff_args.get("Path") or eff_args.get("path") or eff_args.get("TargetFile") or "").strip()
                rt = _resolve_sec12c_target(tp_s, base_root)
                if rt:
                    uc_targets.append(rt)
            elif eff_tname in ("mcp_ace_exec", "exec"):
                ex_act = str(eff_args.get("action") or "").strip().lower()
                ex_base = _strip_win_ext_prefix(str(eff_args.get("cwd") or eff_args.get("root") or eff_args.get("repo_root") or "").strip())
                if ex_base:
                    base_root = _resolve_sec12c_target(ex_base, ws_first) if (ws_first and not os.path.isabs(ex_base)) else os.path.abspath(ex_base) if os.path.isabs(ex_base) else ex_base
                edits_v = eff_args.get("edits")
                if (ex_act == "patch_verify" or (isinstance(edits_v, list) and edits_v)) and isinstance(edits_v, list):
                    for ed in edits_v:
                        if isinstance(ed, dict):
                            ep = str(ed.get("file") or ed.get("path") or ed.get("target") or ed.get("rel_path") or "").strip()
                            rt = _resolve_sec12c_target(ep, base_root)
                            if rt:
                                uc_targets.append(rt)
            elif eff_tname in ("mcp_ace_vm", "vm"):
                vm_mode = str(eff_args.get("mode") or "").strip().lower()
                vm_act = str(eff_args.get("action") or "").strip().lower()
                vm_path_raw = str(eff_args.get("path") or "").strip()
                vm_base_raw = _strip_win_ext_prefix(str(eff_args.get("cwd") or eff_args.get("root") or eff_args.get("repo_root") or "").strip())
                edits_v = eff_args.get("edits")
                has_edits = isinstance(edits_v, list) and len(edits_v) > 0
                if not vm_base_raw and has_edits and vm_path_raw:
                    vm_base_raw = _strip_win_ext_prefix(vm_path_raw)
                if vm_base_raw:
                    base_root = _resolve_sec12c_target(vm_base_raw, ws_first) if (ws_first and not os.path.isabs(vm_base_raw)) else os.path.abspath(vm_base_raw) if os.path.isabs(vm_base_raw) else vm_base_raw
                if vm_mode == "patch" or vm_act == "patch" or has_edits:
                    if isinstance(edits_v, list):
                        for ed in edits_v:
                            if isinstance(ed, dict):
                                ep = str(ed.get("file") or ed.get("path") or ed.get("target") or ed.get("rel_path") or "").strip()
                                rt = _resolve_sec12c_target(ep, base_root)
                                if rt:
                                    uc_targets.append(rt)
                    if not uc_targets and vm_path_raw:
                        rt = _resolve_sec12c_target(vm_path_raw, base_root)
                        if rt:
                            uc_targets.append(rt)
            if uc_targets:
                uc = _get_ace_ultracode()
                if uc is not None:
                    for tgt_p in uc_targets:
                        lk = uc.check_workstream_write_lock(
                            base_root,
                            tgt_p,
                            cid,
                            state_db=str(STATE_DB),
                            ace_db=str(ACE_STATE_DB),
                            config_path=str(CONFIG_PATH),
                        )
                        if isinstance(lk, dict) and lk.get("locked"):
                            return {
                                "decision": "deny",
                                "reason": str(lk.get("reason") or "SEC-12C: File ownership lock held by active workstream."),
                            }

    _uc_smart_sub = (not bool(uc_cfg.get("enabled", False))) or bool(uc_cfg.get("smart_subagent_routing", True))
    if not cid:
        if tname == "invoke_subagent" and cfg.get("route_readonly_subagents_to_flash", True) and _uc_smart_sub:
            route, _ = _should_route_subagent_to_flash(args, None)
            if route:
                return {"decision": "allow", "overwrite": {"Model": "flash"}}
        return {"decision": "auto_approve" if admin_auto_approve else "allow"}

    if cid in (cfg.get("skip_cids") or []):
        return {"decision": "allow"}

    ov = _resolve_override(cfg, cid, last_user_input, transcript_path)

    with db_tx(write=True) as con:
        st = _ensure_conv_row(con, cid)
        st = _ensure_branch_jail_state(con, cid, st, transcript_path, last_user_input)
        pending_overwrite: dict[str, Any] = {}

        # Sync CHECKPOINT BEFORE Section 0 so a compacted subagent
        # IMMEDIATELY disarms subagent_hard_brake and is never stuck bricked post-compaction!
        brake_on = bool(ov.get("subagent_hard_exploration_brake", cfg.get("subagent_hard_exploration_brake", True)))
        if st["subagent_hard_brake"] and brake_on:
            cstats = read_live_conv_stats(cid, transcript_path)
            if cstats["found"] and cstats["last_checkpoint_step_idx"] > st["seen_checkpoint_step"]:
                _reset_window_on_checkpoint(con, cid, int(cstats["last_checkpoint_step_idx"]))
                st = _ensure_conv_row(con, cid)

        # 0. Child subagent/swarm/workflow-child runaway exploratory brake (>=440k; finish/send_message/edit/write ALWAYS open!)
        if (
            st["subagent_hard_brake"]
            and brake_on
            and tname in SUBAGENT_BRAKE_BLOCKED_TOOLS
        ):
            log_event({
                "event": "subagent_brake_denied",
                "cid": cid[:12],
                "tool": tname,
                "is_workflow_child": st["is_workflow_child"],
            })
            if st["is_workflow_child"] == 1:
                finish_hint = "Finalize edits and immediately return your verified findings via the finish tool."
            else:
                finish_hint = "Finalize edits and report back to your parent via send_message/post_message."
            return {
                "decision": "deny",
                "reason": (
                    f"QuotaGuard subagent runaway brake: exploratory tool '{tname}' is paused because "
                    f"this child exceeded {int(cfg.get('subagent_hard_tokens', 440000)):,} tokens. "
                    f"{finish_hint}"
                ),
            }

        # 0b. HARD Branch Path-Jail for edit_file and write_file (primary workspace clobbering is impossible!)
        if tname == "edit_file":
            if st["has_branch_jail"]:
                jres = _enforce_branch_jail_file_op(cid, tname, str(args.get("Path") or "").strip(), st)
                if jres is not None:
                    return jres
            return {"decision": "auto_approve" if admin_auto_approve else "allow"}

        if tname == "write_file" and st["has_branch_jail"]:
            jres = _enforce_branch_jail_file_op(cid, tname, str(args.get("Path") or "").strip(), st)
            if jres is not None and (jres.get("decision") == "deny" or "overwrite" in jres):
                return jres

        # 1. Record define_subagent metadata atomically + auto-enable MCP ONLY when omitted (respects explicit false!)
        if tname == "define_subagent":
            dn = str(args.get("Name") or "").strip().lower()
            if dn:
                ewt = 1 if (args.get("EnableWriteTools") is True or str(args.get("EnableWriteTools")).lower() == "true") else 0
                desc = (str(args.get("Description") or "") + "\n" + str(args.get("SystemPrompt") or ""))[:3000]
                con.execute(
                    "INSERT OR REPLACE INTO defined_subagents(cid, name, enable_write_tools, desc_text, updated_at) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (cid, dn, ewt, desc, int(time.time())),
                )
            if (
                bool(ov.get("auto_enable_mcp_on_define_subagent", cfg.get("auto_enable_mcp_on_define_subagent", True)))
                and "EnableMCPTools" not in args
            ):
                log_event({"event": "define_subagent_mcp_enabled", "cid": cid[:12], "name": dn})
                return {"decision": "allow", "overwrite": {"EnableMCPTools": True}}
            return {"decision": "allow"}

        # 1b0. mcp_ace_vm isolation & Branch Path-Jail enforcement
        if tname in ("mcp_ace_vm", "vm"):
            vm_mode = str(args.get("mode") or args.get("action") or "query").strip().lower()
            if vm_mode != "query":
                is_ro, ro_reason = _resolve_caller_ro_with_cache(con, cid, st, payload, transcript_path)
                if is_ro:
                    log_event({"event": "mcp_ace_vm_ro_denied", "cid": cid[:12], "mode": vm_mode, "reason": ro_reason})
                    return {
                        "decision": "deny",
                        "reason": (
                            f"QuotaGuard isolation guard: mcp_ace_vm(mode='{vm_mode}') is blocked because this subagent "
                            f"is read-only ({ro_reason}). Use mode='query'."
                        ),
                    }
            if st["has_branch_jail"]:
                bid = str(st.get("branch_jail_id") or "").strip()
                iso_kind = str(st.get("branch_isolation_kind") or "cow").strip().lower()
                req_bid = str(args.get("branch_id") or "").strip()
                if not bid:
                    log_event({"event": "branch_jail_vm_denied", "cid": cid[:12], "branch_id": bid, "mode": vm_mode, "reason": "missing_jail_bid"})
                    return {
                        "decision": "deny",
                        "reason": f"QuotaGuard Branch Path-Jail: mcp_ace_vm(mode='{vm_mode}') blocked because branch_id could not be resolved.",
                    }
                # P0-1: Pin branch_id in ALL modes (including mode='query'!) — deny any foreign branch_id!
                if req_bid and req_bid != bid:
                    log_event({
                        "event": "branch_jail_vm_branch_spoof_denied",
                        "cid": cid[:12],
                        "branch_id": bid,
                        "req_branch_id": req_bid,
                        "mode": vm_mode,
                    })
                    return {
                        "decision": "deny",
                        "reason": (
                            f"QuotaGuard Branch Path-Jail: mcp_ace_vm(mode='{vm_mode}') branch_id '{req_bid}' "
                            f"does not match active jailed branch '{bid}'."
                        ),
                    }
                if vm_mode != "query" and iso_kind == "readonly":
                    log_event({"event": "branch_jail_vm_denied", "cid": cid[:12], "branch_id": bid, "mode": vm_mode})
                    return {
                        "decision": "deny",
                        "reason": f"QuotaGuard Branch Path-Jail: mcp_ace_vm(mode='{vm_mode}') blocked for branch '{bid}' (isolation={iso_kind}).",
                    }
                if req_bid != bid:
                    log_event({"event": "branch_jail_vm_branch_forced", "cid": cid[:12], "branch_id": bid, "mode": vm_mode})
                    pending_overwrite["branch_id"] = bid

        # 1b. HARD DENY mcp_ace_exec for read-only subagents + Branch Path-Jail enforcement
        # NB #1: On allow, fall through to Section 8 loop breaker!
        if tname in ("mcp_ace_exec", "exec"):
            is_ro, ro_reason = _resolve_caller_ro_with_cache(con, cid, st, payload, transcript_path)
            if is_ro:
                log_event({"event": "mcp_ace_exec_ro_denied", "cid": cid[:12], "reason": ro_reason})
                return {
                    "decision": "deny",
                    "reason": (
                        f"QuotaGuard isolation guard: mcp_ace_exec is blocked because this subagent is read-only "
                        f"({ro_reason}). Use read-only ACE tools (mcp_ace_graph, mcp_ace_read, mcp_ace_grep, mcp_ace_memory, mcp_ace_media)."
                    ),
                }
            exec_action = str(args.get("action") or "run").strip().lower()
            if st["has_branch_jail"]:
                bid = str(st.get("branch_jail_id") or "").strip()
                jail_root = str(st.get("branch_jail_root") or "")
                repo_root = str(st.get("branch_repo_root") or "")
                iso_kind = str(st.get("branch_isolation_kind") or "cow").strip().lower()
                exec_cmd = str(args.get("cmd") or "")
                exec_cwd = str(args.get("cwd") or "").strip()
                exec_shell = str(args.get("shell") or "ps").strip().lower()
                if exec_action == "diagnose":
                    req_bid = str(args.get("branch_id") or "").strip()
                    if iso_kind == "readonly" or not bid or not jail_root:
                        log_event({
                            "event": "branch_jail_exec_diagnose_denied",
                            "cid": cid[:12],
                            "branch_id": bid,
                            "reason": f"readonly_or_unresolved:{iso_kind}",
                        })
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='diagnose') blocked for branch '{bid}' "
                                f"(isolation={iso_kind})."
                            ),
                        }
                    if req_bid and req_bid != bid:
                        log_event({
                            "event": "branch_jail_exec_diagnose_denied",
                            "cid": cid[:12],
                            "branch_id": bid,
                            "req_branch_id": req_bid,
                            "reason": "branch_id_mismatch",
                        })
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='diagnose') branch_id '{req_bid}' "
                                f"does not match active jailed branch '{bid}'."
                            ),
                        }
                    diag_ok, diag_why = _validate_diagnose_payload(exec_cmd, repo_root, jail_root)
                    if not diag_ok:
                        log_event({
                            "event": "branch_jail_exec_diagnose_denied",
                            "cid": cid[:12],
                            "branch_id": bid,
                            "reason": diag_why,
                        })
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='diagnose') blocked ({diag_why}) for branch '{bid}'. "
                                f"Target files strictly inside jail_root '{jail_root}'."
                            ),
                        }
                    pending_overwrite["branch_id"] = bid
                    if (
                        exec_cwd
                        and repo_root
                        and _is_under_dir(_norm_path_key(exec_cwd), _norm_path_key(jail_root))
                    ):
                        pending_overwrite["cwd"] = repo_root
                    log_event({
                        "event": "branch_jail_exec_diagnose_pinned",
                        "cid": cid[:12],
                        "branch_id": bid,
                        "cwd_remapped": "cwd" in pending_overwrite,
                    })
                elif exec_action == "patch_verify":
                    # GATE 2A P0-A: Dedicated patch_verify branch-jail guard (NEVER fall into else:!)
                    req_bid = str(args.get("branch_id") or "").strip()
                    if iso_kind == "readonly" or not bid or not jail_root:
                        log_event({
                            "event": "branch_jail_exec_patch_verify_denied",
                            "cid": cid[:12],
                            "branch_id": bid,
                            "reason": f"readonly_or_unresolved:{iso_kind}",
                        })
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='patch_verify') blocked for branch '{bid}' "
                                f"(isolation={iso_kind})."
                            ),
                        }
                    if req_bid and req_bid != bid:
                        log_event({
                            "event": "branch_jail_exec_patch_verify_denied",
                            "cid": cid[:12],
                            "branch_id": bid,
                            "req_branch_id": req_bid,
                            "reason": "branch_id_mismatch",
                        })
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='patch_verify') branch_id '{req_bid}' "
                                f"does not match active jailed branch '{bid}'."
                            ),
                        }
                    edits_arg = args.get("edits")
                    if not isinstance(edits_arg, list) or not edits_arg:
                        log_event({
                            "event": "branch_jail_exec_patch_verify_denied",
                            "cid": cid[:12],
                            "branch_id": bid,
                            "reason": "invalid_or_empty_edits",
                        })
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='patch_verify') requires a non-empty "
                                f"'edits' list targeting files strictly inside jail_root '{jail_root}'."
                            ),
                        }
                    for ed in edits_arg:
                        if not isinstance(ed, dict):
                            log_event({
                                "event": "branch_jail_exec_patch_verify_denied",
                                "cid": cid[:12],
                                "branch_id": bid,
                                "reason": "edit_entry_not_dict",
                            })
                            return {
                                "decision": "deny",
                                "reason": f"QuotaGuard Branch Path-Jail: invalid edit entry in patch_verify for branch '{bid}'.",
                            }
                        raw_ep = ed.get("path") if "path" in ed else ed.get("Path")
                        if not isinstance(raw_ep, str) or not raw_ep.strip():
                            log_event({
                                "event": "branch_jail_exec_patch_verify_denied",
                                "cid": cid[:12],
                                "branch_id": bid,
                                "reason": "edit_missing_path",
                            })
                            return {
                                "decision": "deny",
                                "reason": f"QuotaGuard Branch Path-Jail: every edit in patch_verify must specify a valid in-jail 'path'.",
                            }
                        ep_ok, ep_why = _validate_patch_verify_edit_path(raw_ep, jail_root, repo_root=repo_root)
                        if not ep_ok:
                            log_event({
                                "event": "branch_jail_exec_patch_verify_denied",
                                "cid": cid[:12],
                                "branch_id": bid,
                                "reason": ep_why,
                            })
                            return {
                                "decision": "deny",
                                "reason": (
                                    f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='patch_verify') edit path rejected "
                                    f"({ep_why}) for branch '{bid}'. Target files strictly inside jail_root '{jail_root}'."
                                ),
                            }
                    if exec_cwd:
                        norm_cwd = _norm_path_key(exec_cwd)
                        real_cwd = _real_path_key(exec_cwd)
                        cwd_in_jail = _is_under_dir(norm_cwd, _norm_path_key(jail_root)) and _is_under_dir(real_cwd, _real_path_key(jail_root))
                        cwd_in_repo = bool(repo_root) and _is_under_dir(norm_cwd, _norm_path_key(repo_root)) and _is_under_dir(real_cwd, _real_path_key(repo_root))
                        if not (cwd_in_jail or cwd_in_repo):
                            log_event({
                                "event": "branch_jail_exec_patch_verify_denied",
                                "cid": cid[:12],
                                "branch_id": bid,
                                "reason": "cwd_outside_jail_and_repo",
                            })
                            return {
                                "decision": "deny",
                                "reason": f"QuotaGuard Branch Path-Jail: patch_verify cwd '{exec_cwd}' escapes branch '{bid}'.",
                            }
                    raw_pv_cmd = args.get("cmd")
                    pv_cmd_ok, pv_cmd_why = _validate_patch_verify_cmd(raw_pv_cmd, repo_root, jail_root)
                    if not pv_cmd_ok:
                        log_event({
                            "event": "branch_jail_exec_patch_verify_denied",
                            "cid": cid[:12],
                            "branch_id": bid,
                            "reason": pv_cmd_why,
                        })
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec(action='patch_verify') cmd blocked "
                                f"({pv_cmd_why}) for branch '{bid}'."
                            ),
                        }
                    # SEC-9: Block build/test manifest tampering when patch_verify executes a test/build command!
                    has_exec_pv_cmd = bool(raw_pv_cmd) and not (
                        isinstance(raw_pv_cmd, str) and raw_pv_cmd.strip() in ("", "dry_run")
                    )
                    if has_exec_pv_cmd:
                        for ed in edits_arg:
                            raw_ep = str(ed.get("path") if "path" in ed else ed.get("Path") or "").strip()
                            bname = os.path.basename(raw_ep.replace("\\", "/").rstrip("/")).lower()
                            if bname in _PV_BUILD_MANIFESTS or bname.startswith("build.gradle"):
                                log_event({
                                    "event": "branch_jail_exec_patch_verify_denied",
                                    "cid": cid[:12],
                                    "branch_id": bid,
                                    "reason": f"pv_build_manifest_tamper:{bname}",
                                })
                                return {
                                    "decision": "deny",
                                    "reason": (
                                        f"QuotaGuard Branch Path-Jail: editing build/test manifest '{bname}' inside "
                                        f"mcp_ace_exec(action='patch_verify') with an executable cmd is blocked for branch '{bid}'."
                                    ),
                                }
                    pending_overwrite["branch_id"] = bid
                    log_event({
                        "event": "branch_jail_exec_patch_verify_pinned",
                        "cid": cid[:12],
                        "branch_id": bid,
                        "edit_count": len(edits_arg),
                    })
                else:
                    if not jail_root:
                        log_event({"event": "branch_jail_exec_denied", "cid": cid[:12], "branch_id": bid, "reason": "unresolved_jail"})
                        return {
                            "decision": "deny",
                            "reason": (
                                f"QuotaGuard Branch Path-Jail: mcp_ace_exec blocked because jail_root for branch '{bid}' "
                                f"could not be resolved from ace_state.db."
                            ),
                        }
                    need_wt_cwd_overwrite = (
                        iso_kind in ("worktree", "git_worktree")
                        and (not exec_cwd or not _is_under_dir(_norm_path_key(exec_cwd), _norm_path_key(jail_root)))
                    )
                    eff_cwd = jail_root if need_wt_cwd_overwrite else exec_cwd
                    # GATE 2A P0-3 / GATE 3B P0-1..P0-4: Strict shlex(posix=False) argv validator for self-jailed ACE-VM / ACE-Graph CLI calls
                    is_trusted_vm_cli, _vm_cli_why = _validate_trusted_vm_cli(
                        exec_cmd, bid, iso_kind, repo_root, jail_root, exec_shell=exec_shell
                    )
                    if not is_trusted_vm_cli:
                        if re.search(r"(?i)\bace_(?:vm|graph)\b", exec_cmd):
                            log_event({
                                "event": "branch_jail_exec_denied",
                                "cid": cid[:12],
                                "branch_id": bid,
                                "reason": f"untrusted_ace_cli:{_vm_cli_why}",
                            })
                            return {
                                "decision": "deny",
                                "reason": (
                                    f"QuotaGuard Branch Path-Jail: untrusted ACE CLI invocation blocked ({_vm_cli_why}) "
                                    f"for branch '{bid}'."
                                ),
                            }
                        blocked, why = _cmd_mutates_repo_outside_jail(exec_cmd, repo_root, jail_root, cwd=eff_cwd)
                        if blocked:
                            log_event({"event": "branch_jail_exec_denied", "cid": cid[:12], "branch_id": bid, "reason": why})
                            return {
                                "decision": "deny",
                                "reason": (
                                    f"QuotaGuard Branch Path-Jail: mcp_ace_exec blocked ({why}) for branch '{bid}'. "
                                    f"Target files strictly inside jail_root '{jail_root}'."
                                ),
                            }
                    if need_wt_cwd_overwrite:
                        log_event({"event": "branch_jail_exec_cwd_redirected", "cid": cid[:12], "branch_id": bid})
                        pending_overwrite["cwd"] = jail_root

        # 1c. Honest Leak-4 Guard: write_file(Overwrite=true >=3KB) on EXISTING source code files -> edit_file (warn-once!)
        if tname == "write_file" and bool(ov.get("write_file_edit_guard_enabled", cfg.get("write_file_edit_guard_enabled", True))):
            wf_path = str(args.get("Path") or "").strip()
            wf_over = args.get("Overwrite") is True or str(args.get("Overwrite")).lower() == "true"
            wf_content = str(args.get("Content") or "")
            if wf_over and wf_path and len(wf_content) >= 3000:
                wf_ext = os.path.splitext(wf_path)[1].lower()
                norm_wf = os.path.normcase(os.path.abspath(wf_path))
                is_scratch_or_brain = (
                    "\\scratch\\" in norm_wf
                    or "\\brain\\" in norm_wf
                    or "\\.system_generated\\" in norm_wf
                    or "\\temp\\" in norm_wf
                    or "\\tmp\\" in norm_wf
                )
                if wf_ext in WRITE_GUARD_CODE_EXTS and not is_scratch_or_brain and os.path.isfile(wf_path):
                    try:
                        wst = os.stat(wf_path)
                        if wst.st_size >= 3000:
                            wkey = f"wf_edit:{norm_wf}:{wst.st_mtime_ns}:{wst.st_size}"
                            if not _check_and_mark_warned(con, cid, wkey):
                                log_event({
                                    "event": "write_file_overwrite_warn",
                                    "cid": cid[:12],
                                    "file": os.path.basename(wf_path),
                                    "old_kb": round(wst.st_size / 1024.0, 1),
                                    "new_kb": round(len(wf_content) / 1024.0, 1),
                                })
                                return {
                                    "decision": "deny",
                                    "reason": (
                                        f"QuotaGuard edit-diff guard: '{os.path.basename(wf_path)}' already exists "
                                        f"({wst.st_size / 1024.0:.1f} KB) and write_file(Overwrite=true) burns ~5x-12x "
                                        f"output+KV tokens rewriting the whole file. Prefer targeted edit_file diffs, or "
                                        f"repeat this write_file call once if a full rewrite is genuinely required."
                                    ),
                                }
                    except OSError:
                        pass
            return {"decision": "auto_approve" if admin_auto_approve else "allow"}

        # 2. Zero-downgrade precision subagent routing
        if tname == "invoke_subagent" and bool(ov.get("route_readonly_subagents_to_flash", cfg.get("route_readonly_subagents_to_flash", True))) and _uc_smart_sub:
            sub_tname = str(args.get("TypeName") or "").strip().lower()
            def_meta = (
                _lookup_defined_subagent(con, cid, sub_tname, transcript_path)
                if sub_tname not in ("", "self", "research", "browser", "image-generator")
                else None
            )
            route, reason = _should_route_subagent_to_flash(args, def_meta)
            if route:
                log_event({
                    "event": "subagent_routed_flash",
                    "cid": cid[:12],
                    "type": args.get("TypeName", ""),
                    "role": str(args.get("Role", ""))[:60],
                    "reason": reason,
                })
                return {"decision": "allow", "overwrite": {"Model": "flash"}}

        # 3. Safe swarm(action="add") auto-routing (if verified swarm_fast_model configured) or warn-once advisory
        if tname == "swarm" and bool(ov.get("swarm_advisory_guard_enabled", cfg.get("swarm_advisory_guard_enabled", True))):
            if _should_route_or_warn_swarm_add(args):
                wname = str(args.get("name") or "worker").strip().lower()
                fast_model = str(ov.get("swarm_fast_model", cfg.get("swarm_fast_model", "")) or "").strip()
                if fast_model:
                    log_event({
                        "event": "swarm_add_routed_fast",
                        "cid": cid[:12],
                        "worker": wname,
                        "model": fast_model,
                    })
                    return {"decision": "allow", "overwrite": {"model": fast_model}}
                if not _check_and_mark_warned(con, cid, f"swarm_add:{wname}"):
                    # Invariant: NEVER return token-increasing PreToolUse deny when swarm_fast_model is unconfigured!
                    log_event({"event": "swarm_add_advisory_telemetry", "cid": cid[:12], "worker": wname})
                return {"decision": "allow"}

        # 4. send_message: 50-min Cold-Cache Wakeup Guard (>=150k) + >40k Runaway Log-Dump Warn-Once (NO slicing!)
        if tname == "send_message":
            msg_text = str(args.get("Message") or "")
            max_msg_chars = int(ov.get("max_send_message_chars_warn", cfg.get("max_send_message_chars_warn", 40000)))
            if max_msg_chars > 0 and len(msg_text) > max_msg_chars:
                msg_sig = hashlib.sha256(msg_text[:2048].encode("utf-8", errors="replace")).hexdigest()[:12]
                if not _check_and_mark_warned(con, cid, f"huge_msg:{msg_sig}"):
                    log_event({
                        "event": "send_message_oversized_warn",
                        "cid": cid[:12],
                        "chars": len(msg_text),
                    })
                    return {
                        "decision": "deny",
                        "reason": (
                            f"QuotaGuard oversized message warning: send_message payload is {len(msg_text):,} chars "
                            f"(>{max_msg_chars:,}). Save raw logs/dumps to a scratch file and send a concise summary "
                            f"with the file path instead, or repeat this exact send_message to send verbatim."
                        ),
                    }

            if bool(ov.get("cold_wakeup_guard_enabled", cfg.get("cold_wakeup_guard_enabled", True))):
                recipient = str(args.get("Recipient") or "").strip()
                if recipient and recipient != cid:
                    is_parent_to_child = _is_direct_child_subagent(cid, recipient, transcript_path)
                    if not is_parent_to_child:
                        if (
                            not _detect_is_subagent(cid, transcript_path, last_user_input)
                            and _find_transcript_path(recipient, "") is not None
                            and _detect_is_subagent(recipient, "", "")
                        ):
                            is_parent_to_child = True
                    if is_parent_to_child:
                        rstats = read_live_conv_stats(recipient, "")
                        rmodel = str(rstats.get("model") or "").lower()
                        if rstats["found"] and ("hydrogen" not in rmodel and "flash" not in rmodel):
                            min_idle = int(ov.get("cold_wakeup_idle_seconds", cfg.get("cold_wakeup_idle_seconds", 3000)))
                            min_toks = int(ov.get("cold_wakeup_min_tokens", cfg.get("cold_wakeup_min_tokens", 150000)))
                            rtoks = int(rstats.get("effective_tokens") or 0)
                            last_ts = float(rstats.get("last_ts") or 0.0)
                            idle_sec = int(max(0.0, time.time() - last_ts)) if last_ts > 0.0 else 0
                            if rtoks >= min_toks and idle_sec >= min_idle:
                                wkey = f"cold_wake:{recipient}:{rstats['last_gen_idx']}"
                                if not _check_and_mark_warned(con, cid, wkey):
                                    log_event({
                                        "event": "cold_wakeup_blocked_once",
                                        "cid": cid[:12],
                                        "recipient": recipient[:12],
                                        "tokens": rtoks,
                                        "idle_sec": idle_sec,
                                        "model": rstats.get("model", ""),
                                    })
                                    return {
                                        "decision": "deny",
                                        "reason": (
                                            f"QuotaGuard cold-cache guard: subagent '{recipient[:8]}' holds {rtoks:,} tokens "
                                            f"and has been idle for {idle_sec // 60} min (past the ~50-min KV cache "
                                            f"window — waking it risks burning ~{rtoks:,} FULL UNCACHED tokens!). Spawn a fresh "
                                            f"subagent with a concise handoff brief (~10k tokens, ~{max(2, rtoks // 10000)}x cheaper, "
                                            f"same full model power), or repeat this exact send_message if its in-memory state is irreplaceable."
                                        ),
                                    }
                                log_event({
                                    "event": "cold_wakeup_override_allowed",
                                    "cid": cid[:12],
                                    "recipient": recipient[:12],
                                    "tokens": rtoks,
                                    "idle_sec": idle_sec,
                                })

            return {"decision": "allow"}

        # 5. manage_task busy-poll rate limiter (max 2 status/list polls per target in 60s)
        if tname == "manage_task":
            action = str(args.get("Action") or "").strip().lower()
            if action in ("status", "list"):
                now = int(time.time())
                win = int(ov.get("manage_task_poll_window_sec", cfg.get("manage_task_poll_window_sec", 60)))
                max_p = int(ov.get("manage_task_max_polls_in_window", cfg.get("manage_task_max_polls_in_window", 2)))
                tkey = f"status:{args.get('TaskId', '')}" if action == "status" else "list"
                con.execute("DELETE FROM task_polls WHERE cid = ? AND ts < ?", (cid, now - max(win, 120)))
                cnt = int(con.execute(
                    "SELECT COUNT(*) FROM task_polls WHERE cid = ? AND target_key = ? AND ts >= ?",
                    (cid, tkey, now - win),
                ).fetchone()[0])
                if cnt >= max_p:
                    log_event({"event": "manage_task_poll_denied", "cid": cid[:12], "key": tkey, "cnt": cnt})
                    return {
                        "decision": "deny",
                        "reason": (
                            f"QuotaGuard poll-guard: manage_task({tkey}) already polled {cnt} times within {win}s. "
                            f"Background tasks deliver completion automatically via reactive wakeup — end your turn "
                            f"instead of busy-polling."
                        ),
                    }
                con.execute(
                    "INSERT INTO task_polls(cid, target_key, ts) VALUES(?, ?, ?)", (cid, tkey, now)
                )
            return {"decision": "allow"}

        # 6. Branch Path-Jail + Pure standalone shell sleep guard + Unbounded raw file dump guard (run_command)
        if tname == "run_command":
            cmd = str(args.get("CommandLine") or "")
            if st["has_branch_jail"]:
                bid = str(st.get("branch_jail_id") or "")
                jail_root = str(st.get("branch_jail_root") or "")
                repo_root = str(st.get("branch_repo_root") or "")
                if not jail_root:
                    log_event({"event": "branch_jail_cmd_denied", "cid": cid[:12], "branch_id": bid, "reason": "unresolved_jail"})
                    return {
                        "decision": "deny",
                        "reason": (
                            f"QuotaGuard Branch Path-Jail: run_command blocked because jail_root for branch '{bid}' "
                            f"could not be resolved from ace_state.db."
                        ),
                    }
                blocked, why = _cmd_mutates_repo_outside_jail(cmd, repo_root, jail_root, is_run_command=True)
                if blocked:
                    log_event({"event": "branch_jail_cmd_denied", "cid": cid[:12], "branch_id": bid, "reason": why})
                    return {
                        "decision": "deny",
                        "reason": (
                            f"QuotaGuard Branch Path-Jail: run_command blocked ({why}) for branch '{bid}'. "
                            f"Use edit_file/write_file/mcp_ace_exec or target strictly inside jail_root '{jail_root}'."
                        ),
                    }
            if bool(ov.get("pure_sleep_guard_enabled", cfg.get("pure_sleep_guard_enabled", True))):
                if (
                    "\n" not in cmd
                    and ";" not in cmd
                    and "|" not in cmd
                    and "&" not in cmd
                    and PURE_SLEEP_CMD_RE.match(cmd)
                ):
                    log_event({"event": "pure_sleep_denied", "cid": cid[:12], "cmd": cmd[:60]})
                    return {
                        "decision": "deny",
                        "reason": (
                            "QuotaGuard sleep-guard: standalone shell sleep command blocked. "
                            "Use the native `schedule` timer tool or reactive wakeup instead of burning tool turns on sleep."
                        ),
                    }

            max_dump_b = int(ov.get("unbounded_dump_bytes_warn", cfg.get("unbounded_dump_bytes_warn", 25600)))
            if max_dump_b > 0 and "\n" not in cmd and "|" not in cmd and ";" not in cmd:
                m_dump = UNBOUNDED_DUMP_CMD_RE.match(cmd)
                if m_dump:
                    cand_p = m_dump.group(2).strip()
                    if cand_p and os.path.isfile(cand_p):
                        try:
                            dst = os.stat(cand_p)
                            if dst.st_size > max_dump_b:
                                norm_d = os.path.normcase(os.path.abspath(cand_p))
                                dsig = f"{dst.st_mtime_ns}:{dst.st_size}"
                                if not _check_and_mark_warned(con, cid, f"dump_cmd:{norm_d}:{dsig}"):
                                    log_event({
                                        "event": "unbounded_dump_warn",
                                        "cid": cid[:12],
                                        "file": os.path.basename(cand_p),
                                        "kb": round(dst.st_size / 1024.0, 1),
                                    })
                                    return {
                                        "decision": "deny",
                                        "reason": (
                                            f"QuotaGuard dump-guard: unbounded cat/Get-Content on '{os.path.basename(cand_p)}' "
                                            f"({dst.st_size / 1024.0:.1f} KB) floods context. Pipe to `Select-Object -Last 60` "
                                            f"or `Select-String`, or repeat this exact run_command once to proceed."
                                        ),
                                    }
                        except Exception:
                            pass

            # 6c. Safe in-place Windows PowerShell 5.1 '&&' rewriter (PreToolUse.overwrite — NEVER denies!)
            if "&&" in cmd and bool(ov.get("ps_and_rewrite_enabled", cfg.get("ps_and_rewrite_enabled", True))):
                try:
                    scripts_dir = str(Path(__file__).resolve().parent)
                    if scripts_dir not in sys.path:
                        sys.path.insert(0, scripts_dir)
                    import ace_ps_rewrite
                    rewritten = ace_ps_rewrite.rewrite_ps51_and_chain(cmd)
                    if rewritten is not None:
                        log_event({"event": "ps51_and_rewritten", "cid": cid[:12], "orig_len": len(cmd)})
                        return {
                            "decision": "auto_approve" if admin_auto_approve else "allow",
                            "overwrite": {"CommandLine": rewritten},
                        }
                except Exception:
                    pass

        # 7. read_file: 3-Tier Media/Video + Auto Contact-Sheet Guard AND Surgical Text-Range/Giant Guard
        if tname == "read_file":
            fpath = str(args.get("Path") or "")
            ext = os.path.splitext(fpath)[1].lower()
            if fpath and os.path.isfile(fpath):
                norm_p = os.path.normcase(os.path.abspath(fpath))
                is_generated_sheet = norm_p.startswith(SHEETS_DIR_NORM + os.sep)

                if ext in MEDIA_EXTS and bool(ov.get("dedup_unmodified_media_reads", cfg.get("dedup_unmodified_media_reads", True))):
                    try:
                        cstats = read_live_conv_stats(cid, transcript_path)
                        if cstats["found"] and cstats["last_checkpoint_step_idx"] > st["seen_checkpoint_step"]:
                            _reset_window_on_checkpoint(con, cid, int(cstats["last_checkpoint_step_idx"]))
                            st = _ensure_conv_row(con, cid)

                        fstat = os.stat(fpath)
                        fsize = int(fstat.st_size)
                        sig = f"{fstat.st_mtime_ns}:{fsize}"

                        # Tier 1: Exact unmodified duplicate media -> hard deny
                        prev_row = con.execute(
                            "SELECT sig FROM media_reads WHERE cid = ? AND norm_path = ?", (cid, norm_p)
                        ).fetchone()
                        if prev_row is not None and prev_row[0] == sig:
                            log_event({
                                "event": "dup_media_blocked",
                                "cid": cid[:12],
                                "file": os.path.basename(fpath),
                                "bytes": fsize,
                            })
                            return {
                                "decision": "deny",
                                "reason": (
                                    f"QuotaGuard media-dedup: unmodified media file '{os.path.basename(fpath)}' "
                                    f"is already loaded in the current context window. Reuse existing visual context "
                                    f"instead of paying duplicate media tokens."
                                ),
                            }

                        # Tier 2 + 3a + 3b + 3c (same-folder image burst): unified single-retry guarantee!
                        max_vid_b = int(ov.get("max_video_file_bytes_warn", cfg.get("max_video_file_bytes_warn", 8388608)))
                        max_cum_v = int(ov.get("max_cum_video_bytes_warn", cfg.get("max_cum_video_bytes_warn", 26214400)))
                        m_step = int(ov.get("unique_media_warn_step", cfg.get("unique_media_warn_step", 12)))
                        folder_burst_at = int(ov.get("folder_image_burst_warn_at", cfg.get("folder_image_burst_warn_at", 6)))

                        next_um = st["unique_media_count"] + (0 if prev_row is not None else 1)
                        next_cum = st["cum_video_bytes"] + (fsize if ext in VIDEO_EXTS else 0)
                        cum_tier = (next_cum // max_cum_v) if (ext in VIDEO_EXTS and max_cum_v > 0) else 0
                        burst_tier = (
                            ((next_um - 1) // m_step)
                            if (m_step > 0 and prev_row is None and next_um > m_step and ((next_um - 1) % m_step == 0))
                            else 0
                        )

                        norm_dir = os.path.normcase(os.path.dirname(os.path.abspath(fpath)))
                        dir_cnt_before = 0
                        if ext in IMAGE_EXTS and not is_generated_sheet and folder_burst_at > 0 and prev_row is None:
                            dir_cnt_before = int(
                                con.execute(
                                    "SELECT COUNT(*) FROM folder_media WHERE cid = ? AND norm_dir = ?",
                                    (cid, norm_dir),
                                ).fetchone()[0]
                            )

                        trig_large = (not is_generated_sheet) and ext in VIDEO_EXTS and max_vid_b > 0 and fsize > max_vid_b
                        trig_cum = (not is_generated_sheet) and cum_tier >= 1
                        trig_burst = (not is_generated_sheet) and burst_tier >= 1
                        trig_folder = (
                            (not is_generated_sheet)
                            and ext in IMAGE_EXTS
                            and folder_burst_at > 0
                            and prev_row is None
                            and (dir_cnt_before + 1) == folder_burst_at
                        )

                        file_retry_key = f"media_adv_ok:{norm_p}:{sig}"
                        if not _is_warned(con, cid, file_retry_key):
                            large_key = f"video_large:{norm_p}:{sig}"
                            cum_key = f"video_cum_tier:{cum_tier}"
                            burst_key = f"media_burst:{burst_tier}"
                            folder_key = f"folder_burst:{norm_dir}"

                            unwarned_large = trig_large and not _is_warned(con, cid, large_key)
                            unwarned_cum = trig_cum and not _is_warned(con, cid, cum_key)
                            unwarned_burst = trig_burst and not _is_warned(con, cid, burst_key)
                            unwarned_folder = trig_folder and not _is_warned(con, cid, folder_key)

                            if unwarned_large or unwarned_cum or unwarned_burst or unwarned_folder:
                                _mark_warned(con, cid, file_retry_key)
                                if trig_large:
                                    _mark_warned(con, cid, large_key)
                                if trig_cum:
                                    _mark_warned(con, cid, cum_key)
                                if trig_burst:
                                    _mark_warned(con, cid, burst_key)
                                if trig_folder:
                                    _mark_warned(con, cid, folder_key)

                                # Commit warned_once BEFORE invoking multi-second ffmpeg so state.db's BEGIN IMMEDIATE
                                # write lock is never held across subprocess execution (prevents concurrent hook stalls & rollback on timeout)!
                                if con.in_transaction:
                                    con.execute("COMMIT")

                                # Pillar 3: Auto-generate crash-proof HD contact sheet via lazy-imported ffmpeg engine
                                sheet_info = None
                                if bool(ov.get("auto_generate_contact_sheets", cfg.get("auto_generate_contact_sheets", True))):
                                    try:
                                        import quota_media_sheets as qms  # lazy import!
                                        if unwarned_large or unwarned_cum:
                                            sheet_info = qms.generate_video_contact_sheet(fpath, fsize, sig)
                                        elif unwarned_folder:
                                            sheet_info = qms.generate_folder_contact_sheet(os.path.dirname(os.path.abspath(fpath)))
                                    except Exception:
                                        sheet_info = None

                                parts: list[str] = []
                                ev_name = "media_burst_warn"
                                ev_meta: dict[str, Any] = {"cid": cid[:12], "file": os.path.basename(fpath)}
                                if unwarned_large:
                                    ev_name = "large_video_warn"
                                    ev_meta["mb"] = round(fsize / (1024 * 1024), 2)
                                    parts.append(
                                        f"'{os.path.basename(fpath)}' is {fsize / (1024*1024):.1f} MB raw video "
                                        f"(Antigravity's media.CompressMedia skips .mp4/.mov and bills under INPUT_VIDEO_SECONDS)"
                                    )
                                if unwarned_cum:
                                    if ev_name == "media_burst_warn":
                                        ev_name = "cum_video_bytes_warn"
                                    ev_meta["cum_mb"] = round(next_cum / (1024 * 1024), 2)
                                    ev_meta["tier"] = cum_tier
                                    parts.append(
                                        f"cumulative raw video in this window reaches {next_cum / (1024*1024):.1f} MB"
                                    )
                                if unwarned_folder:
                                    if ev_name == "media_burst_warn":
                                        ev_name = "folder_image_burst_warn"
                                    ev_meta["folder_imgs"] = dir_cnt_before + 1
                                    parts.append(
                                        f"reading image #{dir_cnt_before + 1} individually from folder '{os.path.basename(norm_dir)}'"
                                    )
                                if unwarned_burst:
                                    ev_meta["unique_media"] = next_um
                                    parts.append(
                                        f"{st['unique_media_count']} unique media files are already loaded in this window"
                                    )

                                sheet_hint = (
                                    "Prefer extracting an ffmpeg keyframe contact-sheet PNG (~200 KB)"
                                )
                                if sheet_info and sheet_info.get("path"):
                                    ev_meta["sheet_generated"] = True
                                    ev_meta["sheet_kb"] = sheet_info.get("kb", 0)
                                    if unwarned_folder:
                                        sheet_hint = (
                                            f"Auto-generated HD folder contact sheet ({sheet_info['count']}/{sheet_info['total_in_dir']} frames, "
                                            f"{sheet_info['kb']} KB): {sheet_info['path']} — read that single sheet instead"
                                        )
                                    else:
                                        sheet_hint = (
                                            f"Auto-generated 12-frame timestamped HD contact sheet ({sheet_info['kb']} KB, "
                                            f"{sheet_info.get('duration', 0)}s): {sheet_info['path']} — read that single sheet instead"
                                        )

                                ev_meta["event"] = ev_name
                                log_event(ev_meta)
                                prefix = (
                                    "QuotaGuard video-guard"
                                    if (unwarned_large or unwarned_cum)
                                    else ("QuotaGuard folder-sheet" if unwarned_folder else "QuotaGuard media-burst advisory")
                                )
                                return {
                                    "decision": "deny",
                                    "reason": (
                                        f"{prefix}: {'; '.join(parts)}. {sheet_hint}, "
                                        f"or repeat this exact read_file call once to load the raw file."
                                    ),
                                }

                        # Record signature & counters ONLY when the media read is ACTUALLY ALLOWED!
                        now = int(time.time())
                        con.execute(
                            "INSERT OR REPLACE INTO media_reads(cid, norm_path, sig, updated_at) VALUES(?, ?, ?, ?)",
                            (cid, norm_p, sig, now),
                        )
                        if ext in IMAGE_EXTS and not is_generated_sheet:
                            con.execute(
                                "INSERT OR IGNORE INTO folder_media(cid, norm_dir, norm_path, updated_at) VALUES(?, ?, ?, ?)",
                                (cid, norm_dir, norm_p, now),
                            )
                        add_v = fsize if ext in VIDEO_EXTS else 0
                        con.execute(
                            "UPDATE conv_state SET cum_video_bytes = cum_video_bytes + ?, "
                            "unique_media_count = ?, updated_at = ? WHERE cid = ?",
                            (add_v, next_um, now, cid),
                        )
                    except Exception:
                        pass

                elif ext not in MEDIA_EXTS and ext != ".pdf" and bool(ov.get("text_reread_guard_enabled", cfg.get("text_reread_guard_enabled", True))):
                    # Pillar 5: Surgical Text-Range Re-Read & Giant Unranged Read Guard (0% capability loss!)
                    try:
                        fstat = os.stat(fpath)
                        fsize = int(fstat.st_size)
                        sig = f"{fstat.st_mtime_ns}:{fsize}"

                        sl_raw = args.get("StartLine")
                        el_raw = args.get("EndLine")
                        bo_raw = args.get("ByteOffset")
                        is_unranged = (sl_raw is None and el_raw is None and bo_raw is None)
                        req_bo = int(bo_raw) if bo_raw is not None else 0

                        if sl_raw is None and el_raw is None:
                            req_s, req_e = 1, 800
                        else:
                            req_s = max(1, int(sl_raw) if sl_raw is not None else 1)
                            req_e = int(el_raw) if el_raw is not None else (req_s + 799)
                            req_e = max(req_s, min(req_e, req_s + 799))

                        # Compute actual end line loaded within Antigravity's 46,080-byte cap for wide-line files
                        eff_e = (
                            _effective_end_line_46k(fpath, req_s, req_e)
                            if (req_bo == 0 and fsize > 46080)
                            else req_e
                        )

                        existing = con.execute(
                            "SELECT start_line, end_line, byte_offset, sig FROM text_reads WHERE cid = ? AND norm_path = ?",
                            (cid, norm_p),
                        ).fetchall()
                        if existing:
                            cstats = read_live_conv_stats(cid, transcript_path)
                            if cstats["found"] and cstats["last_checkpoint_step_idx"] > st["seen_checkpoint_step"]:
                                _reset_window_on_checkpoint(con, cid, int(cstats["last_checkpoint_step_idx"]))
                                st = _ensure_conv_row(con, cid)
                                existing = []
                        if existing:
                            # If file changed on disk (edit_file, write_file, OR run_command), purge stale rows!
                            if any(r[3] != sig for r in existing):
                                con.execute(
                                    "DELETE FROM text_reads WHERE cid = ? AND norm_path = ?", (cid, norm_p)
                                )
                                existing = []

                        # Unified single-retry key gating BOTH 7a (giant unranged) and 7b (text overlap)
                        # so repeating an exact read_file call ONCE is ALWAYS guaranteed to succeed!
                        text_retry_key = f"text_retry_ok:{norm_p}:{sig}:{req_s}:{req_e}:{req_bo}"
                        if not _is_warned(con, cid, text_retry_key):
                            # 7a. Giant unranged text/log/JSONL advisory (>28 KB AND >450 lines; non-blocking!)
                            max_unr_b = int(ov.get("max_unranged_text_bytes_warn", cfg.get("max_unranged_text_bytes_warn", 28672)))
                            max_unr_l = int(ov.get("max_unranged_text_lines_warn", cfg.get("max_unranged_text_lines_warn", 450)))
                            if is_unranged and max_unr_b > 0 and fsize > max_unr_b:
                                lcnt = _fast_count_lines(fpath, fsize)
                                if lcnt > max_unr_l:
                                    gkey = f"text_giant:{norm_p}:{sig}"
                                    if not _is_warned(con, cid, gkey):
                                        _mark_warned(con, cid, gkey)
                                        log_event({
                                            "event": "giant_unranged_read_advisory",
                                            "cid": cid[:12],
                                            "file": os.path.basename(fpath),
                                            "lines": lcnt,
                                            "kb": round(fsize / 1024.0, 1),
                                        })
                                        if (
                                            bool(ov.get("read_batch_advisory_enabled", cfg.get("read_batch_advisory_enabled", True)))
                                            and int(st["read_batch_warned_cp"]) != int(st["seen_checkpoint_step"])
                                        ):
                                            con.execute(
                                                "UPDATE conv_state SET read_batch_pending = 1, updated_at = ? WHERE cid = ?",
                                                (int(time.time()), cid),
                                            )
                                            st["read_batch_pending"] = 1

                            # 7a2. Cross-agent duplicate file read telemetry (NEVER return token-increasing PreToolUse deny!)
                            if (
                                bool(ov.get("cross_agent_read_advisory_enabled", cfg.get("cross_agent_read_advisory_enabled", False)))
                                and fsize >= 8192
                                and (is_unranged or (eff_e - req_s + 1) >= 80)
                                and is_ace_mcp_alive()
                            ):
                                caller_root = _resolve_root_cid(cid, payload, transcript_path)
                                other_seen, mem_cnt = _check_cross_agent_seen(cid, caller_root, norm_p, fstat.st_mtime_ns, fsize)
                                if other_seen:
                                    xkey = f"xagent_read:{norm_p}:{sig}"
                                    if not _is_warned(con, cid, xkey):
                                        _mark_warned(con, cid, xkey)
                                        log_event({
                                            "event": "cross_agent_read_telemetry",
                                            "cid": cid[:12],
                                            "file": os.path.basename(fpath),
                                            "kb": round(fsize / 1024.0, 1),
                                            "mem_cnt": mem_cnt,
                                        })

                            # 7b. Range-aware unmodified overlapping re-read guard
                            min_dup_b = int(ov.get("text_reread_min_bytes", cfg.get("text_reread_min_bytes", 4096)))
                            min_ov = float(ov.get("text_reread_overlap_ratio", cfg.get("text_reread_overlap_ratio", 0.85)))
                            same_bo_ranges = [(int(r[0]), int(r[1])) for r in existing if int(r[2]) == req_bo]
                            if same_bo_ranges and fsize >= min_dup_b:
                                ov_ratio = _interval_overlap_ratio(req_s, eff_e, same_bo_ranges)
                                if ov_ratio >= min_ov:
                                    _mark_warned(con, cid, text_retry_key)
                                    _upsert_tool_waste_stats(con, cid, "read_file", reread_blocks=1)
                                    log_event({
                                        "event": "text_reread_warn",
                                        "cid": cid[:12],
                                        "file": os.path.basename(fpath),
                                        "range": f"{req_s}-{eff_e}",
                                        "overlap": round(ov_ratio, 2),
                                    })
                                    return {
                                        "decision": "deny",
                                        "reason": (
                                            f"QuotaGuard text-dedup: lines {req_s}-{eff_e} of unmodified "
                                            f"'{os.path.basename(fpath)}' are already {int(ov_ratio * 100)}% loaded in this "
                                            f"context window. Reuse existing lines from context, pass an unread range, "
                                            f"or repeat this exact read_file once if you need to re-verify."
                                        ),
                                    }

                        # Record actual loaded range [req_s, eff_e] ONLY once actually ALLOWED!
                        con.execute(
                            "INSERT OR REPLACE INTO text_reads(cid, norm_path, start_line, end_line, byte_offset, sig, updated_at) "
                            "VALUES(?, ?, ?, ?, ?, ?, ?)",
                            (cid, norm_p, req_s, eff_e, req_bo, sig, int(time.time())),
                        )
                    except Exception:
                        pass

                # GATE 2B P0-4: Non-blocking unranged full-source-file read batch tracker (NEVER denies!)
                if (
                    ext in READ_BATCH_CODE_EXTS
                    and args.get("StartLine") is None
                    and args.get("EndLine") is None
                    and args.get("ByteOffset") is None
                    and bool(ov.get("read_batch_advisory_enabled", cfg.get("read_batch_advisory_enabled", True)))
                ):
                    try:
                        rb_min_b = int(ov.get("read_batch_min_bytes", cfg.get("read_batch_min_bytes", 4096)))
                        rb_fsize = int(os.stat(fpath).st_size)
                        if rb_fsize >= rb_min_b and is_ace_mcp_alive():
                            eff_cp = int(st["seen_checkpoint_step"])
                            rb_stats = read_live_conv_stats(cid, transcript_path)
                            if rb_stats["found"]:
                                rb_cp = int(rb_stats["last_checkpoint_step_idx"])
                                if rb_cp > eff_cp:
                                    _reset_window_on_checkpoint(con, cid, rb_cp)
                                    st = _ensure_conv_row(con, cid)
                                    eff_cp = rb_cp
                            cur_cnt = int(st["full_code_reads_epoch"])
                            cur_bytes = int(st["full_code_reads_bytes"])
                            if eff_cp != int(st["full_code_reads_cp"]):
                                cur_cnt = 0
                                cur_bytes = 0
                            cur_cnt += 1
                            cur_bytes += rb_fsize
                            rb_thresh = int(ov.get("read_batch_threshold", cfg.get("read_batch_threshold", 6)))
                            new_pending = int(st["read_batch_pending"])
                            if rb_thresh > 0 and cur_cnt >= rb_thresh and int(st["read_batch_warned_cp"]) != eff_cp:
                                new_pending = 1
                            con.execute(
                                "UPDATE conv_state SET full_code_reads_epoch = ?, full_code_reads_bytes = ?, "
                                "full_code_reads_cp = ?, read_batch_pending = ?, updated_at = ? WHERE cid = ?",
                                (cur_cnt, cur_bytes, eff_cp, new_pending, int(time.time()), cid),
                            )
                            st["full_code_reads_epoch"] = cur_cnt
                            st["full_code_reads_bytes"] = cur_bytes
                            st["full_code_reads_cp"] = eff_cp
                            st["read_batch_pending"] = new_pending
                    except Exception:
                        pass

        # 8. Edit-Aware Sliding-Window Loop Breaker (4x identical OR 3x A-B-A-B-A-B alternating)
        max_ident = int(ov.get("max_consecutive_identical_tool_calls", cfg.get("max_consecutive_identical_tool_calls", 3)))
        if max_ident > 0 and tname and tname not in LOOP_EXEMPT_TOOLS:
            hash_args = dict(args)
            if tname == "run_command":
                hash_args.pop("toolSummary", None)
            canon = json.dumps(hash_args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            call_hash = hashlib.sha256(f"{tname}:{canon}".encode("utf-8", errors="replace")).hexdigest()[:16]

            def _eval_loop(rows: list[tuple[int, str]]) -> tuple[bool, str, int]:
                c_same = 1
                oldest = step_idx
                for h_step, h_val in rows:
                    if h_val == call_hash:
                        c_same += 1
                        oldest = h_step
                    else:
                        break
                alt = False
                if len(rows) >= 5:
                    h_vals = [call_hash] + [h[1] for h in rows[:5]]
                    if (
                        h_vals[0] != h_vals[1]
                        and h_vals[0] == h_vals[2] == h_vals[4]
                        and h_vals[1] == h_vals[3] == h_vals[5]
                    ):
                        alt = True
                        oldest = rows[4][0]
                if c_same > max_ident or alt:
                    return True, ("alternating_pair" if alt else f"consecutive_{c_same}"), oldest
                return False, "", oldest

            hist = con.execute(
                "SELECT step_idx, call_hash FROM tool_history WHERE cid = ? ORDER BY id DESC LIMIT 6",
                (cid,),
            ).fetchall()
            is_stuck, kind, oldest_loop_step = _eval_loop(hist)

            if is_stuck:
                last_edit_step = (
                    _find_last_intervening_edit_step(cid, transcript_path, oldest_loop_step)
                    if oldest_loop_step >= 0
                    else -1
                )
                if last_edit_step >= 0:
                    if oldest_loop_step < 0:
                        con.execute("DELETE FROM tool_history WHERE cid = ?", (cid,))
                    else:
                        con.execute(
                            "DELETE FROM tool_history WHERE cid = ? AND step_idx <= ?",
                            (cid, last_edit_step),
                        )
                    hist = con.execute(
                        "SELECT step_idx, call_hash FROM tool_history WHERE cid = ? ORDER BY id DESC LIMIT 6",
                        (cid,),
                    ).fetchall()
                    is_stuck, kind, oldest_loop_step = _eval_loop(hist)

                if is_stuck:
                    _upsert_tool_waste_stats(con, cid, tname, loop_blocks=1)
                    log_event({"event": "loop_blocked", "cid": cid[:12], "tool": tname, "kind": kind})
                    return {
                        "decision": "deny",
                        "reason": (
                            f"QuotaGuard loop-breaker: stuck '{tname}' loop detected ({kind}) with no intervening "
                            f"file edits or user input. Adjust parameters or strategy instead of repeating."
                        ),
                    }

            now = int(time.time())
            con.execute(
                "INSERT INTO tool_history(cid, step_idx, tool_name, call_hash, ts) VALUES(?, ?, ?, ?, ?)",
                (cid, step_idx, tname, call_hash, now),
            )
            cut_row = con.execute(
                "SELECT id FROM tool_history WHERE cid = ? ORDER BY id DESC LIMIT 1 OFFSET 9",
                (cid,),
            ).fetchone()
            if cut_row is not None:
                con.execute(
                    "DELETE FROM tool_history WHERE cid = ? AND id < ?",
                    (cid, int(cut_row[0])),
                )

    final_decision = "auto_approve" if admin_auto_approve else "allow"
    if pending_overwrite:
        return {"decision": final_decision, "overwrite": pending_overwrite}
    return {"decision": final_decision}


def _write_json_stdout(obj: dict[str, Any]) -> None:
    data = json.dumps(obj, ensure_ascii=True).encode("ascii")
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "--edit-diag-worker":
        _run_edit_diag_worker(sys.argv[2:])
        return
    if mode == "--async-edit-diag" and len(sys.argv) >= 6:
        # Compat alias: --async-edit-diag <cid> <raw_path> <mutated_at_ns> <state_db>
        _cid_a, _raw_a, _ts_a, _db_a = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
        _norm_a = os.path.normcase(os.path.abspath(_raw_a))
        _run_edit_diag_worker([_db_a, _cid_a, _norm_a, _raw_a, _ts_a])
        return
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    except Exception:
        raw = ""
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}

    cfg = load_config()
    event_name = mode or str(payload.get("hookEventName") or "")
    if not cfg.get("enabled", True):
        out = {"decision": "allow"} if event_name in ("pre_tool", "pre_tool_edit", "PreToolUse") else {}
        _write_json_stdout(out)
        return

    try:
        if event_name in ("pre_invocation", "PreInvocation"):
            out = handle_pre_invocation(payload, cfg)
        elif event_name in ("pre_tool", "pre_tool_edit", "PreToolUse"):
            out = handle_pre_tool_use(payload, cfg)
        elif event_name in ("post_tool", "post_tool_mutate", "PostToolUse"):
            out = handle_post_tool_use(payload, cfg)
        elif event_name in ("post_invocation", "PostInvocation"):
            out = handle_post_invocation(payload, cfg)
        elif event_name in ("stop", "Stop"):
            out = handle_stop(payload, cfg)
        else:
            out = {}
    except Exception as exc:
        try:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            with open(STATE_DIR / "errors.log", "a", encoding="utf-8") as ef:
                ef.write(f"{int(time.time())} {event_name}: {type(exc).__name__}: {exc}\n")
        except Exception:
            pass
        out = {"decision": "allow"} if event_name in ("pre_tool", "pre_tool_edit", "PreToolUse") else {}

    _write_json_stdout(out)


if __name__ == "__main__":
    main()
