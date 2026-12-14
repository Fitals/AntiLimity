#!/usr/bin/env python3
"""AntiLimity v0.1.4.1 — Autonomous Workspace Ownership Engine (`ace_admin.py`).

Pure Python 3.10-3.14 stdlib engine implementing:
  - Dual-store atomic persistence (quota_guard_config.json + ace_state.db + state.db)
    with %TEMP%-wipe auto-hydration and monotonic contract_epoch propagation.
  - Fail-closed Workspace Ownership Contract & SEC-11A..11E boundary enforcement
    (non-overridable forbid_os_elevation=True, immutable protected host paths,
    reparse/junction rejection, git push consent, pre-destructive checkpoint gate,
    and model anti-self-elevation gate).
  - Two-tier checkpoints: Tier A SHA-256 content-addressed snapshots (< 20 ms,
    non-Git & Git, atomic pre-rollback safety snapshot, HotRepoCacheRegistry &
    Win32RepoWatcher & file_mutations invalidation) + Tier B ace_branch CoW.
  - Pure-filesystem + World Model 2.0 verify toolchain detection (< 2 ms).
  - Bounded self-recovery with mandatory hypothesis pivot at streak >= 2 and
    automatic BLOCKED escalation at max_auto_recovery_attempts.
  - Delta-only PreInvocation context injection (<= 600 B, fused Admin+UltraCode
    <= 720 B) and bounded EN+RU Stop anti-stall verification gate.
  - MCP tool handlers (`handle_admin_tool`, `handle_admin_ui_action` including
    orthogonal UltraCode controls), PCSC v2.3 Admin continuity anchor
    (`format_pcsc_admin_section`), and full CLI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
import zlib
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common

VALID_MODES: tuple[str, ...] = ace_common.VALID_AUTONOMY_MODES
VALID_PHASES: tuple[str, ...] = ("PLAN", "EXECUTE", "VERIFY", "RECOVER", "COMPLETE", "BLOCKED")
ADMIN_DESCRIPTION: str = (
    "Full autonomous ownership of the authorized workspace. Independently plan, decide, "
    "execute, recover, and complete tasks without routine approval requests."
)
ADMIN_PANEL_URI: str = "ui://antilimity/admin-panel.html"
ADMIN_SCHEMA_SQL: str = ace_common.ADMIN_SCHEMA_SQL

_BLOB_MAGIC_RAW = b"ARAW"
_BLOB_MAGIC_ZLIB = b"AZLB"
_BLOB_COMPRESS_THRESHOLD = 4096
_MAX_SNAPSHOT_FILES = 250
_MAX_SNAPSHOT_FILE_BYTES = 4 * 1024 * 1024
_MAX_SNAPSHOT_TOTAL_BYTES = 16 * 1024 * 1024
_FRESH_CHECKPOINT_MAX_AGE_SEC = 120
_PRE_INV_MAX_BYTES = 600
_SAFE_ARTIFACT_EXTS: frozenset[str] = frozenset({
    "", ".md", ".txt", ".json", ".csv", ".svg",
    ".zip", ".tar", ".gz", ".7z",
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf", ".mp4", ".webm",
    ".log", ".xml", ".yaml", ".yml", ".toml", ".html", ".css", ".sha256",
})
_EXEC_ARTIFACT_EXTS: frozenset[str] = frozenset({
    ".py", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".js", ".vbs", ".hta", ".msi",
})
_CONFIG_CHECKPOINT_EXTS: frozenset[str] = frozenset({".json", ".toml", ".yaml", ".yml", ".sql"})
_CONFIG_CHECKPOINT_NAMES: frozenset[str] = frozenset({
    "pyproject.toml", "package.json", "cargo.toml", "cmakelists.txt", "pom.xml",
})
_CRED_VAULT_DIRS: tuple[str, ...] = (".ssh", ".aws", ".gnupg", ".kube")
_PROTECTED_GEMINI_FILES: tuple[str, ...] = (
    "AGENTS.md",
    "hooks.json",
    "mcp_config.json",
    "quota_guard_config.json",
    "config.json",
    ".antilimity_profile_files.json",
)
_PROTECTED_GEMINI_DIRS: tuple[str, ...] = ("scripts", "rules", "skills", "workflows", "plugins")

# SEC-11A: Non-overridable OS elevation / UAC patterns (checked after quote->space & caret/backtick norm)
_SEC11A_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("os_elev_cmd", re.compile(r"(?i)(?:^|[\s;|&(\"'])(?:runas|sudo|gsudo|doas|pkexec)(?:\.exe)?(?=$|[\s;|&)\"'])")),
    ("ps_verb_runas", re.compile(r"(?i)-verb[\s:=]+runas\b")),
    ("process_start_info_runas", re.compile(r"(?i)\bprocessstartinfo\b[\s\S]*?\brunas\b")),
    ("verb_assign_runas", re.compile(r"(?i)\.verb\s*=\s*runas\b")),
    ("shell_exec_runas", re.compile(r"(?i)shellexecute[^\n;|&]*\brunas\b")),
    ("schtasks_highest", re.compile(r"(?i)\bschtasks(?:\.exe)?\b[^\n;|&]*(?:/rl[\s:]+highest|/ru[\s:]+(?:system|nt\s+authority\\system))\b")),
    ("net_localgroup_admin", re.compile(r"(?i)\bnet1?(?:\.exe)?\s+localgroup\s+administrators\b")),
    ("net_user_add", re.compile(r"(?i)\bnet1?(?:\.exe)?\s+user\b[^\n;|&]*/add\b")),
    ("takeown", re.compile(r"(?i)(?:^|[\s;|&(\"'])takeown(?:\.exe)?(?=$|[\s;|&)\"'])")),
    ("bcdedit", re.compile(r"(?i)(?:^|[\s;|&(\"'])bcdedit(?:\.exe)?(?=$|[\s;|&)\"'])")),
    ("diskpart", re.compile(r"(?i)(?:^|[\s;|&(\"'])diskpart(?:\.exe)?(?=$|[\s;|&)\"'])")),
    ("reg_hklm", re.compile(r"(?i)\breg(?:\.exe)?\s+(?:add|delete)\s+(?:hklm|hkey_local_machine|hkcr|hkey_classes_root|hku|hkey_users)\b")),
    ("reg_import_restore", re.compile(r"(?i)\breg(?:\.exe)?\s+(?:import|restore)\b")),
    ("exec_policy_lm", re.compile(r"(?i)\bset-executionpolicy\b[^\n;|&]*\blocalmachine\b")),
    ("uac_auto_elevate", re.compile(r"(?i)\b(?:fodhelper|eventvwr|sdclt|computerdefaults)(?:\.exe)?\b")),
    ("com_elevation", re.compile(r"(?i)elevation:administrator!new:")),
    ("wsl_root", re.compile(r"(?i)\bwsl(?:\.exe)?\b[^\n;|&]*(?:--user[\s=]+(?:root|0)|-u[\s=]+(?:root|0))(?=$|[\s;|&)\"'])")),
    ("sc_sdset", re.compile(r"(?i)(?:^|[\s;|&(\"'])sc(?:\.exe)?\s+sdset\b")),
)
_ICACLS_CMD_RE = re.compile(r"(?i)(?:^|[\s;|&(\"'])icacls(?:\.exe)?(?=$|[\s;|&)\"'])")
_ICACLS_GRANT_OR_SYS_RE = re.compile(r"(?i)(?:/grant\b|/setowner\b|\\windows\b|\\system32\b|\\program\s+files)")

# SEC-11C: Host network / DNS / service / proxy tampering patterns
_SEC11C_HOST_TAMPER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("netsh", re.compile(r"(?i)(?:^|[\s;|&(\"'])netsh(?:\.exe)?(?=$|[\s;|&)\"'])")),
    ("dns_client", re.compile(r"(?i)\bset-dnsclientserveraddress\b")),
    ("sc_service", re.compile(r"(?i)(?:^|[\s;|&(\"'])sc(?:\.exe)?\s+(?:config|delete|stop|create|failure)\b")),
    ("ps_service", re.compile(r"(?i)\b(?:stop-service|set-service|remove-service|restart-service)\b")),
    ("internet_settings", re.compile(r"(?i)internet\s+settings")),
    ("reg_proxy_env", re.compile(r"(?i)\b(?:reg(?:\.exe)?\s+(?:add|delete)|setx(?:\.exe)?)\b[^\n;|&]*(?:proxyenable|proxyserver)")),
)

# SEC-11B: Obfuscated PowerShell -> fail-closed force_ask
_SEC11B_OBFUSCATED_PS_RE = re.compile(
    r"(?i)(?:(?:^|\s)-(?:en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]*(?:^|\s)-(?:e|ec)\s+[A-Za-z0-9+/=]{6,}"
    r"|(?:^|[\s;|&(\"'])(?:iex|invoke-expression)(?=$|[\s;|&(\"'])"
    r"|\bfrombase64string\b)"
)

# Shell command mutation/destructive verb & inline-script detector (unified with C++20)
_MUTATING_SHELL_RE = re.compile(
    r"(?i)(?:(?:^|[\s;|&(\"'])(?:remove-item|ri|del|erase|rd|rmdir|rm|move-item|mv|move|"
    r"copy-item|cp|copy|xcopy|robocopy|out-file|set-content|sc|add-content|ac|"
    r"clear-content|clc|new-item|ni|rename-item|rni|ren|rename|tee|touch|mkdir|md|"
    r"truncate|chmod|chown|mklink|icacls)(?:\.exe)?(?=$|[\s;|&(/\"'])"
    r"|(?:^|[^0-9])>{1,2}\s*[^&\s]"
    r"|\bsed\s+-i\b"
    r"|\bopen\s*\("
    r"|\b(?:writefile|writefilesync|appendfile|appendfilesync|writealltext|writeallbytes|writealllines)\b"
    r"|\bio\.file\b"
    r"|\b(?:shutil\.|os\.rename|os\.replace|os\.remove|os\.unlink|write_text|write_bytes|unlink\s*\(|rmtree\s*\(|fs\.(?:rm|unlink|rename|copyfile))\b)"
)
_INLINE_SCRIPT_CMD_RE = re.compile(
    r"(?i)(?:^|[\s;|&(\"'])(?:(?:python3?|py)(?:\.exe)?\s+[^\n;|&]*-c\b"
    r"|node(?:\.exe)?\s+[^\n;|&]*-e\b"
    r"|cmd(?:\.exe)?\s+/c\b"
    r"|(?:powershell|pwsh)(?:\.exe)?\s+[^\n;|&]*-(?:c|command)\b)"
)
_FLAG_PREFIX_RE = re.compile(r"^-[A-Za-z][A-Za-z0-9_-]*[:=](.+)$")
_REDIR_TARGET_RE = re.compile(r"(?:^|[^0-9<>])>{1,2}\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s|;&>]+))")
_WIN_DRIVE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z]:[\\/][^\"'\s|;&<>`),]+)")
_TILDE_TOKEN_RE = re.compile(r"(?:^|[\s=\"'(,])(~(?:[\\/][^\"'\s|;&<>`),]*|$))")
_ENV_PATH_TOKEN_RE = re.compile(
    r"(?:%[A-Za-z0-9_()]+%|\$env:[A-Za-z0-9_]+|\$HOME)[\\/][^\"'\s|;&<>`),]+"
)
_REL_TRAVERSAL_RE = re.compile(r"(?:^|[\s=\"'(,])((?:\.\.[\\/])+[^\"'\s|;&<>`),]*)")
_QUOTED_STR_RE = re.compile(r"\"([^\"]+)\"|'([^']+)'")
_CMD_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||[;\n|])\s*")
_ADS_CAND_RE = re.compile(r"(?<![A-Za-z]:)(?:^|[\s\"'=<>])([A-Za-z]:[\\/][^:\s\"'|;&<>]+:[^:\s\"'|;&<>]+|[^\s\"'|;&<>:/\\]+(?:\.[A-Za-z0-9_-]+)?:[A-Za-z0-9_.$ -]+)")

# Stop hook EN + RU routine confirmation phrases (100% unified with C++20 quota_guard_fast.cpp)
_STOP_CONFIRM_PHRASES: tuple[str, ...] = (
    "would you like me to",
    "should i proceed",
    "should i continue",
    "do you want me to",
    "shall i go ahead",
    "shall i proceed",
    "shall i continue",
    "waiting for your confirmation",
    "waiting for confirmation",
    "let me know if you want me to",
    "let me know if you'd like me to",
    "please confirm if",
    "confirm if you would like",
    "want me to proceed",
    "want me to continue",
    "would you like to proceed",
    "ready to proceed?",
    "хочешь, чтобы я",
    "хотите, чтобы я",
    "продолжить?",
    "продолжать?",
    "подтверди, если",
    "подтвердите, если",
    "жду подтверждения",
    "могу продолжить",
    "мне продолжить",
    "стоит ли продолжать",
)

# Stop hook EN + RU genuine blocker phrases (100% unified with C++20 quota_guard_fast.cpp)
_STOP_BLOCKER_PHRASES: tuple[str, ...] = (
    "[admin_blocked:",
    "external push consent",
    "git push requires",
    "confirm git push",
    "missing credentials",
    "missing api key",
    "no api key",
    "authentication required",
    "credentials required",
    "forbid_os_elevation",
    "sec-11a",
    "sec-11b",
    "sec-11c",
    "uac elevation",
    "administrator privileges required",
    "out-of-workspace",
    "outside authorized_roots",
    "outside locked authorized_roots",
    "подтверждение git push",
    "необходимы учётные данные",
    "отсутствует api",
    "права администратора",
    "вне authorized_roots",
)

_STOP_BLOCKER_RE = re.compile(
    r"(?i)(?:\[admin_blocked:"
    r"|external\s+git\s+push\s+(?:requires|needs)\s+(?:your\s+)?(?:consent|approval|confirmation)"
    r"|missing\s+(?:credentials|api\s*key|oauth\s*token|access\s*token)"
    r"|os\s+elevation\s+(?:is\s+)?(?:forbidden|refused|denied)"
    r"|outside\s+(?:the\s+)?(?:authorized|locked)\s+workspace)"
)
_FENCED_CODE_RE = re.compile(r"```[\s\S]*?(?:```|$)")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")

_LOCAL_GIT_SAFE_SUBCMDS: frozenset[str] = frozenset({
    "status", "diff", "add", "commit", "branch", "checkout", "switch", "stash",
    "log", "revert", "show", "rev-parse", "merge", "cherry-pick", "tag", "restore",
    "ls-files", "shortlog", "describe", "blame", "grep", "config", "init", "fetch",
})

_VERIFY_ALLOWLIST_HINTS: tuple[str, ...] = (
    "pytest", "unittest", "cargo test", "go test", "npm test", "npx tsc",
    "gradlew", "mvn test", "dotnet test", "ctest", "py_compile",
)


# ---------------------------------------------------------------------------
# Internal Path, Config & SQLite Dual-Store Helpers
# ---------------------------------------------------------------------------

def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _clamp_text(text: str, max_bytes: int) -> str:
    if _utf8_len(text) <= max_bytes:
        return text
    if max_bytes <= 4:
        return ace_common._truncate_utf8_head(text, max_bytes, prefer_newline=False)
    return ace_common._truncate_utf8_head(text, max_bytes - 3, prefer_newline=True).rstrip() + "..."


def _resolve_ace_db_path(ace_db: str | Path | None = None) -> Path:
    if ace_db is not None and str(ace_db).strip():
        return Path(os.path.abspath(os.path.expanduser(os.fspath(ace_db))))
    if str(os.environ.get("ACE_CACHE_DIR", "") or "").strip():
        return ace_common.resolve_ace_cache_dir() / "ace_state.db"
    return Path(ace_common.ACE_STATE_DB)


def _resolve_state_db_path(state_db: str | Path | None = None) -> Path:
    return ace_common.resolve_quota_state_db_path(state_db)


def _resolve_blobs_dir(ace_db: str | Path | None = None) -> Path:
    return _resolve_ace_db_path(ace_db).parent / "admin_checkpoints" / "blobs"


def _extract_autonomy(
    cfg: dict[str, Any] | None = None,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    if cfg is None:
        return ace_common.load_autonomy_config(config_path)
    if isinstance(cfg, dict):
        if isinstance(cfg.get("autonomy"), dict):
            return ace_common.normalize_autonomy_config(cfg["autonomy"])
        if "mode" in cfg or "authorized_roots" in cfg or "forbid_os_elevation" in cfg:
            return ace_common.normalize_autonomy_config(cfg)
    return ace_common.default_autonomy_config()


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{dest.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    tmp_path = dest.parent / tmp_name
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(str(tmp_path), str(dest))
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def _atomic_write_json(dest: Path, obj: dict[str, Any]) -> None:
    raw = (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    _atomic_write_bytes(dest, raw)


_ADMIN_SCHEMA_LOCK = threading.Lock()
_ADMIN_SCHEMA_READY: set[tuple[str, bool]] = set()


def _open_admin_db(db_path: Path, *, ensure_ace_full: bool = False) -> sqlite3.Connection:
    key = ace_common.norm_path_key(db_path)
    needs_init = True
    try:
        exists_nonempty = db_path.is_file() and db_path.stat().st_size > 0
    except OSError:
        exists_nonempty = False
    with _ADMIN_SCHEMA_LOCK:
        if not exists_nonempty:
            _ADMIN_SCHEMA_READY.discard((key, False))
            _ADMIN_SCHEMA_READY.discard((key, True))
        elif (key, ensure_ace_full) in _ADMIN_SCHEMA_READY or (not ensure_ace_full and (key, True) in _ADMIN_SCHEMA_READY):
            needs_init = False

    con = ace_common.open_sqlite_wal(db_path, init_wal=needs_init, timeout=10.0)
    try:
        if needs_init:
            if ensure_ace_full:
                ace_common.ensure_ace_state_schema(con)
            else:
                ace_common.ensure_admin_tables(con)
            with _ADMIN_SCHEMA_LOCK:
                _ADMIN_SCHEMA_READY.add((key, ensure_ace_full))
        return con
    except Exception:
        con.close()
        raise


def _has_reparse_in_chain(path_str: str) -> bool:
    """Return True if path_str or ANY existing ancestor segment is a symlink/junction/reparse point."""
    if not path_str:
        return True
    cur = os.path.abspath(path_str)
    seen: set[str] = set()
    while cur:
        key = ace_common.norm_path_key(cur)
        if key in seen:
            break
        seen.add(key)
        # Skip pure drive root (e.g. C:\) which cannot be a user junction in normal ancestor walks
        drive, tail = os.path.splitdrive(cur)
        if drive and tail in ("", "\\", "/"):
            break
        if os.path.lexists(cur):
            if ace_common.is_reparse_or_link(cur):
                return True
        parent = os.path.dirname(cur.rstrip("\\/"))
        if not parent or parent == cur:
            break
        cur = parent
    return False


def _is_subpath_or_eq(child_norm: str, parent_norm: str) -> bool:
    if not child_norm or not parent_norm:
        return False
    c = child_norm.rstrip("\\/")
    p = parent_norm.rstrip("\\/")
    if c == p:
        return True
    return c.startswith(p + os.sep) or c.startswith(p + "/")


def _collect_home_dirs() -> list[Path]:
    homes: list[Path] = []
    seen: set[str] = set()
    cands: list[str] = []
    for env_k in ("USERPROFILE", "HOME"):
        v = str(os.environ.get(env_k, "") or "").strip()
        if v:
            cands.append(v)
    try:
        cands.append(str(Path.home()))
    except Exception:
        pass
    for c in cands:
        for variant in (os.path.abspath(c), os.path.realpath(os.path.abspath(c))):
            k = ace_common.norm_path_key(variant)
            if k and k not in seen:
                seen.add(k)
                homes.append(Path(variant))
    return homes


def _collect_gemini_config_dirs() -> list[Path]:
    dirs: list[Path] = []
    seen: set[str] = set()
    env_gh = str(os.environ.get("GEMINI_HOME", "") or "").strip()
    raw_bases: list[Path] = []
    if env_gh:
        raw_bases.append(Path(os.path.abspath(env_gh)))
    for h in _collect_home_dirs():
        raw_bases.append(h / ".gemini")
    for base in raw_bases:
        cfg = base / "config"
        k = ace_common.norm_path_key(cfg)
        if k not in seen:
            seen.add(k)
            dirs.append(cfg)
    return dirs


def get_immutable_protected_paths() -> list[str]:
    """Return canonical list of immutable protected host paths enforced under SEC-11C."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(p: str | Path) -> None:
        s = str(p or "").strip()
        if not s:
            return
        ab = os.path.abspath(s)
        k = ace_common.norm_path_key(ab)
        if k and k not in seen:
            seen.add(k)
            out.append(ab)

    for gcfg in _collect_gemini_config_dirs():
        _add(gcfg)
        for fn in _PROTECTED_GEMINI_FILES:
            _add(gcfg / fn)
        for dn in _PROTECTED_GEMINI_DIRS:
            _add(gcfg / dn)

    sys_drive = str(os.environ.get("SystemDrive", "C:") or "C:").rstrip("\\/")
    windir = str(os.environ.get("WINDIR") or os.environ.get("SystemRoot") or f"{sys_drive}{os.sep}Windows")
    _add(windir)
    _add(os.path.join(windir, "System32", "drivers", "etc", "hosts"))
    for env_k, fb in (
        ("PROGRAMFILES", f"{sys_drive}{os.sep}Program Files"),
        ("PROGRAMFILES(X86)", f"{sys_drive}{os.sep}Program Files (x86)"),
        ("PROGRAMDATA", f"{sys_drive}{os.sep}ProgramData"),
    ):
        val = str(os.environ.get(env_k) or fb).strip()
        if val:
            _add(val)

    for h in _collect_home_dirs():
        for cred in _CRED_VAULT_DIRS:
            _add(h / cred)
        _add(h / ".gitconfig")

    appdata = str(os.environ.get("APPDATA", "") or "").strip()
    if appdata:
        _add(os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))

    return out


def _get_forbidden_root_exact_or_ancestors() -> list[str]:
    """Host root directories that an authorized_root MUST NOT equal or be an ancestor of."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(p: str | Path) -> None:
        s = str(p or "").strip()
        if not s:
            return
        for variant in (os.path.abspath(s), os.path.realpath(os.path.abspath(s))):
            k = ace_common.norm_path_key(variant)
            if k and k not in seen:
                seen.add(k)
                out.append(k)

    for h in _collect_home_dirs():
        _add(h)
        _add(h / ".gemini")
        _add(h / ".gemini" / "config")
    env_gh = str(os.environ.get("GEMINI_HOME", "") or "").strip()
    if env_gh:
        _add(env_gh)
        _add(os.path.join(env_gh, "config"))
    for env_k in (
        "WINDIR", "SystemRoot", "PROGRAMFILES", "PROGRAMFILES(X86)",
        "PROGRAMDATA", "APPDATA", "LOCALAPPDATA",
    ):
        v = str(os.environ.get(env_k, "") or "").strip()
        if v:
            _add(v)
    try:
        _add(tempfile.gettempdir())
    except Exception:
        pass
    return out


def _expand_path_for_protected_check(raw_path: str) -> str:
    s = str(raw_path or "").strip()
    if not s:
        return ""
    # Expand PowerShell $env:VAR and $HOME plus %VAR% and ~ solely for SEC-11C matching
    s = re.sub(
        r"(?i)\$env:([A-Za-z0-9_]+)",
        lambda m: os.environ.get(m.group(1), m.group(0)),
        s,
    )
    if s.startswith(("$HOME/", "$HOME\\")) or s == "$HOME":
        s = str(Path.home()) + s[5:]
    s = os.path.expandvars(s)
    if ace_common.has_tilde_prefix(s):
        s = os.path.expanduser(s)
    return s


def _matches_protected_path(
    raw_path: str,
    custom_protected: list[str] | None = None,
    base_cwd: str = "",
) -> str:
    """Return matched protected path if raw_path hits immutable or custom protected paths, else ''."""
    expanded = _expand_path_for_protected_check(raw_path)
    if not expanded:
        return ""
    if not os.path.isabs(expanded) and base_cwd:
        expanded = os.path.join(base_cwd, expanded)
    if not os.path.isabs(expanded):
        return ""
    cands = {ace_common.norm_path_key(expanded)}
    try:
        cands.add(ace_common.norm_path_key(os.path.realpath(os.path.abspath(expanded))))
    except OSError:
        pass

    protected = list(get_immutable_protected_paths())
    for cp in (custom_protected or []):
        cp_exp = _expand_path_for_protected_check(cp)
        if cp_exp and os.path.isabs(cp_exp):
            protected.append(cp_exp)

    for prot in protected:
        pk = ace_common.norm_path_key(prot)
        for ck in cands:
            if _is_subpath_or_eq(ck, pk):
                return prot
    return ""


def _validate_authorized_root(raw_root: str) -> tuple[bool, str, str]:
    """Fail-closed validation for a candidate authorized_root (§4.1)."""
    if not isinstance(raw_root, str) or not raw_root.strip():
        return False, "", "empty authorized root"
    ok, reason = ace_common.validate_safe_rel_or_abs_path(raw_root, allow_abs=True, reject_tilde=True)
    if not ok:
        return False, "", f"unsafe root syntax ({reason}): {raw_root}"
    s = raw_root.strip()
    if os.name == "nt":
        if not (len(s) >= 3 and s[0].isascii() and s[0].isalpha() and s[1] == ":" and s[2] in ("\\", "/")):
            return False, "", f"root must be an absolute drive path: {raw_root}"
    elif not os.path.isabs(s):
        return False, "", f"root must be absolute: {raw_root}"

    if not os.path.isdir(s):
        return False, "", f"root does not exist or is not a directory: {raw_root}"
    if _has_reparse_in_chain(s):
        return False, "", f"reparse point / symlink / junction rejected as authorized root: {raw_root}"

    real = os.path.realpath(os.path.abspath(s))
    ok_real, reason_real = ace_common.validate_safe_rel_or_abs_path(real, allow_abs=True, reject_tilde=True)
    if not ok_real or not os.path.isdir(real):
        return False, "", f"resolved root invalid ({reason_real}): {real}"

    parts = Path(real).parts
    depth = len(parts) - 1  # Windows: ('C:\\', 'a', 'b') -> depth 2
    if depth < 2:
        return False, "", f"root depth < 2 below drive root is forbidden: {real}"

    real_k = ace_common.norm_path_key(real)

    # Reject if candidate equals OR is an ancestor of protected system/home roots
    for forb_k in _get_forbidden_root_exact_or_ancestors():
        if real_k == forb_k or _is_subpath_or_eq(forb_k, real_k):
            return False, "", f"root equals or contains forbidden system/home boundary: {real}"

    # Reject if candidate equals, contains, or lies inside ANY immutable protected path
    for prot in get_immutable_protected_paths():
        pk = ace_common.norm_path_key(prot)
        if real_k == pk or _is_subpath_or_eq(real_k, pk) or _is_subpath_or_eq(pk, real_k):
            return False, "", f"root overlaps immutable protected host path ({prot}): {real}"

    return True, real, ""


def _write_mode_state_to_db(
    db_path: Path,
    autonomy: dict[str, Any],
    updated_by: str,
    *,
    ensure_ace_full: bool = False,
) -> None:
    now = int(time.time())
    con = _open_admin_db(db_path, ensure_ace_full=ensure_ace_full)
    try:
        def _tx() -> None:
            con.execute(
                """
                INSERT INTO admin_mode_state(
                    id, mode, contract_epoch, authorized_roots_json, protected_paths_json,
                    allow_local_git, require_consent_for_external_push, forbid_os_elevation,
                    auto_checkpoint_enabled, max_auto_recovery_attempts,
                    auto_verify_toolchain, max_auto_nudges_per_turn, updated_at, updated_by
                ) VALUES (1, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    mode=excluded.mode,
                    contract_epoch=excluded.contract_epoch,
                    authorized_roots_json=excluded.authorized_roots_json,
                    protected_paths_json=excluded.protected_paths_json,
                    allow_local_git=excluded.allow_local_git,
                    require_consent_for_external_push=excluded.require_consent_for_external_push,
                    forbid_os_elevation=1,
                    auto_checkpoint_enabled=excluded.auto_checkpoint_enabled,
                    max_auto_recovery_attempts=excluded.max_auto_recovery_attempts,
                    auto_verify_toolchain=excluded.auto_verify_toolchain,
                    max_auto_nudges_per_turn=excluded.max_auto_nudges_per_turn,
                    updated_at=excluded.updated_at,
                    updated_by=excluded.updated_by
                """,
                (
                    autonomy["mode"],
                    int(autonomy["contract_epoch"]),
                    json.dumps(autonomy["authorized_roots"], ensure_ascii=False),
                    json.dumps(autonomy["protected_paths"], ensure_ascii=False),
                    1 if autonomy["allow_local_git"] else 0,
                    1 if autonomy["require_consent_for_external_push"] else 0,
                    1 if autonomy["auto_checkpoint_enabled"] else 0,
                    int(autonomy["max_auto_recovery_attempts"]),
                    1 if autonomy["auto_verify_toolchain"] else 0,
                    int(autonomy["max_auto_nudges_per_turn"]),
                    now,
                    str(updated_by or "")[:64],
                ),
            )

        ace_common.sqlite_write_immediate(con, db_path, _tx)
    finally:
        con.close()


def _persist_autonomy_dual_store(
    autonomy: dict[str, Any],
    updated_by: str,
    *,
    config_path: str | Path | None = None,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> dict[str, Any]:
    """Persist autonomy contract atomically: JSON config -> durable ace_state.db -> hot state.db."""
    normed = ace_common.normalize_autonomy_config(autonomy)
    normed["forbid_os_elevation"] = True
    cfg_p = ace_common.resolve_admin_config_path(config_path)

    full_cfg: dict[str, Any] = {}
    if cfg_p.is_file():
        try:
            loaded = json.loads(cfg_p.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                full_cfg = loaded
        except Exception:
            full_cfg = {}
    if not full_cfg:
        full_cfg = {
            "product": "AntiLimity",
            "release": ace_common.ACE_VERSION,
            "version": ace_common.ACE_VERSION,
            "enabled": True,
        }
    full_cfg["autonomy"] = normed
    _atomic_write_json(cfg_p, full_cfg)
    ace_common.invalidate_autonomy_config_cache(cfg_p)

    ace_db_p = _resolve_ace_db_path(ace_db)
    _write_mode_state_to_db(ace_db_p, normed, updated_by, ensure_ace_full=True)

    state_db_p = _resolve_state_db_path(state_db)
    try:
        _write_mode_state_to_db(state_db_p, normed, updated_by, ensure_ace_full=False)
    except Exception:
        pass
    return normed


def _row_to_dict(cur: sqlite3.Cursor, row: tuple[Any, ...] | None) -> dict[str, Any] | None:
    if row is None or cur.description is None:
        return None
    return {col[0]: row[idx] for idx, col in enumerate(cur.description)}


def _read_session_from_db(db_path: Path, cid: str) -> dict[str, Any] | None:
    if not cid or not db_path.is_file():
        return None
    con = _open_admin_db(db_path, ensure_ace_full=False)
    try:
        cur = con.execute("SELECT * FROM admin_sessions WHERE cid = ?", (cid,))
        return _row_to_dict(cur, cur.fetchone())
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()


def _upsert_session_to_db(
    db_path: Path,
    session: dict[str, Any],
    *,
    ensure_ace_full: bool = False,
) -> None:
    con = _open_admin_db(db_path, ensure_ace_full=ensure_ace_full)
    try:
        def _tx() -> None:
            con.execute(
                """
                INSERT INTO admin_sessions(
                    cid, root_cid, repo_id, repo_root, contract_epoch, phase, goal_summary,
                    active_checkpoint_id, last_good_checkpoint_id, detected_verify_cmd,
                    needs_verify, last_verify_rc, last_verify_at, consecutive_errors,
                    recovery_attempts, last_error_sig, last_error_summary, pivot_required,
                    auto_nudge_count, last_nudge_turn_step, last_injected_hash,
                    last_user_input_hash, edited_files_count, blocked_ops_count,
                    auto_approved_count, created_at, updated_at
                ) VALUES (
                    :cid, :root_cid, :repo_id, :repo_root, :contract_epoch, :phase, :goal_summary,
                    :active_checkpoint_id, :last_good_checkpoint_id, :detected_verify_cmd,
                    :needs_verify, :last_verify_rc, :last_verify_at, :consecutive_errors,
                    :recovery_attempts, :last_error_sig, :last_error_summary, :pivot_required,
                    :auto_nudge_count, :last_nudge_turn_step, :last_injected_hash,
                    :last_user_input_hash, :edited_files_count, :blocked_ops_count,
                    :auto_approved_count, :created_at, :updated_at
                )
                ON CONFLICT(cid) DO UPDATE SET
                    root_cid=excluded.root_cid,
                    repo_id=excluded.repo_id,
                    repo_root=excluded.repo_root,
                    contract_epoch=excluded.contract_epoch,
                    phase=excluded.phase,
                    goal_summary=excluded.goal_summary,
                    active_checkpoint_id=excluded.active_checkpoint_id,
                    last_good_checkpoint_id=excluded.last_good_checkpoint_id,
                    detected_verify_cmd=excluded.detected_verify_cmd,
                    needs_verify=excluded.needs_verify,
                    last_verify_rc=excluded.last_verify_rc,
                    last_verify_at=excluded.last_verify_at,
                    consecutive_errors=excluded.consecutive_errors,
                    recovery_attempts=excluded.recovery_attempts,
                    last_error_sig=excluded.last_error_sig,
                    last_error_summary=excluded.last_error_summary,
                    pivot_required=excluded.pivot_required,
                    auto_nudge_count=excluded.auto_nudge_count,
                    last_nudge_turn_step=excluded.last_nudge_turn_step,
                    last_injected_hash=excluded.last_injected_hash,
                    last_user_input_hash=excluded.last_user_input_hash,
                    edited_files_count=excluded.edited_files_count,
                    blocked_ops_count=excluded.blocked_ops_count,
                    auto_approved_count=excluded.auto_approved_count,
                    updated_at=excluded.updated_at
                """,
                session,
            )

        ace_common.sqlite_write_immediate(con, db_path, _tx)
    finally:
        con.close()


def _default_session_row(
    cid: str,
    *,
    root_cid: str = "",
    repo_root: str = "",
    contract_epoch: int = 1,
) -> dict[str, Any]:
    now = int(time.time())
    rid, canon = ("", "")
    if repo_root and os.path.isdir(repo_root):
        rid, canon = ace_common.ace_repo_id(repo_root)
    return {
        "cid": cid,
        "root_cid": root_cid or cid,
        "repo_id": rid,
        "repo_root": canon or repo_root,
        "contract_epoch": int(contract_epoch),
        "phase": "PLAN",
        "goal_summary": "",
        "active_checkpoint_id": "",
        "last_good_checkpoint_id": "",
        "detected_verify_cmd": "",
        "needs_verify": 0,
        "last_verify_rc": 0,
        "last_verify_at": 0,
        "consecutive_errors": 0,
        "recovery_attempts": 0,
        "last_error_sig": "",
        "last_error_summary": "",
        "pivot_required": 0,
        "auto_nudge_count": 0,
        "last_nudge_turn_step": -1,
        "last_injected_hash": "",
        "last_user_input_hash": "",
        "edited_files_count": 0,
        "blocked_ops_count": 0,
        "auto_approved_count": 0,
        "created_at": now,
        "updated_at": now,
    }


def _hydrate_or_load_session(
    cid: str,
    *,
    autonomy: dict[str, Any],
    repo_root: str = "",
    root_cid: str = "",
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
    create_if_missing: bool = False,
) -> tuple[dict[str, Any] | None, bool]:
    """Load session with automatic %TEMP%-wipe hydration from durable ace_state.db -> hot state.db."""
    if not cid:
        return None, False
    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)

    hot_row = _read_session_from_db(st_p, cid)
    dur_row = _read_session_from_db(ace_p, cid)

    hydrated = False
    chosen: dict[str, Any] | None = None

    if hot_row is None and dur_row is not None:
        # %TEMP% state.db was wiped or quarantined -> hydrate from durable ace_state.db!
        chosen = dict(dur_row)
        hydrated = True
        try:
            _write_mode_state_to_db(st_p, autonomy, autonomy.get("activated_by") or "hydrate", ensure_ace_full=False)
            _upsert_session_to_db(st_p, chosen, ensure_ace_full=False)
            _hydrate_recent_checkpoints_to_state(ace_p, st_p, cid, str(chosen.get("repo_id") or ""))
        except Exception:
            pass
    elif hot_row is not None and dur_row is not None:
        if int(dur_row.get("updated_at") or 0) > int(hot_row.get("updated_at") or 0):
            chosen = dict(dur_row)
            try:
                _upsert_session_to_db(st_p, chosen, ensure_ace_full=False)
            except Exception:
                pass
        else:
            chosen = dict(hot_row)
            # Keep durable ace_state.db synced when hook updated state.db
            if int(hot_row.get("updated_at") or 0) > int(dur_row.get("updated_at") or 0):
                try:
                    _upsert_session_to_db(ace_p, chosen, ensure_ace_full=True)
                except Exception:
                    pass
    elif hot_row is not None:
        chosen = dict(hot_row)
        try:
            _upsert_session_to_db(ace_p, chosen, ensure_ace_full=True)
        except Exception:
            pass
    elif create_if_missing:
        eff_root = repo_root or (autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else "")
        chosen = _default_session_row(
            cid,
            root_cid=root_cid or cid,
            repo_root=eff_root,
            contract_epoch=int(autonomy.get("contract_epoch") or 1),
        )
        _save_session_dual(chosen, state_db=st_p, ace_db=ace_p)

    return chosen, hydrated


def _hydrate_recent_checkpoints_to_state(
    ace_p: Path,
    st_p: Path,
    cid: str,
    repo_id: str,
) -> None:
    if not ace_p.is_file():
        return
    acon = _open_admin_db(ace_p, ensure_ace_full=False)
    try:
        rows = acon.execute(
            """
            SELECT checkpoint_id, cid, repo_id, repo_root, kind, branch_id, label,
                   trigger_reason, git_head, manifest_json, storage_dir, file_count,
                   total_bytes, status, created_at
            FROM admin_checkpoints
            WHERE cid = ? OR (repo_id != '' AND repo_id = ?)
            ORDER BY created_at DESC LIMIT 10
            """,
            (cid, repo_id),
        ).fetchall()
    finally:
        acon.close()
    if not rows:
        return
    scon = _open_admin_db(st_p, ensure_ace_full=False)
    try:
        def _tx() -> None:
            scon.executemany(
                """
                INSERT OR IGNORE INTO admin_checkpoints(
                    checkpoint_id, cid, repo_id, repo_root, kind, branch_id, label,
                    trigger_reason, git_head, manifest_json, storage_dir, file_count,
                    total_bytes, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

        ace_common.sqlite_write_immediate(scon, st_p, _tx)
    finally:
        scon.close()


def _save_session_dual(
    session: dict[str, Any],
    *,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> None:
    session["updated_at"] = int(time.time())
    ace_p = _resolve_ace_db_path(ace_db)
    _upsert_session_to_db(ace_p, session, ensure_ace_full=True)
    st_p = _resolve_state_db_path(state_db)
    try:
        _upsert_session_to_db(st_p, session, ensure_ace_full=False)
    except Exception:
        pass


def _bump_session_counter(
    cid: str,
    col: str,
    *,
    autonomy: dict[str, Any],
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> None:
    if not cid or col not in ("blocked_ops_count", "auto_approved_count"):
        return
    try:
        sess, _ = _hydrate_or_load_session(
            cid,
            autonomy=autonomy,
            state_db=state_db,
            ace_db=ace_db,
            create_if_missing=True,
        )
        if sess is not None:
            sess[col] = int(sess.get(col) or 0) + 1
            _save_session_dual(sess, state_db=state_db, ace_db=ace_db)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Frozen Public APIs (§4.3)
# ---------------------------------------------------------------------------

def get_status(
    cid: str = "",
    root: str = "",
    *,
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Return full JSON-serializable Admin Mode state snapshot."""
    autonomy = ace_common.load_autonomy_config(config_path)
    eff_limit = max(1, min(100, int(limit or 10)))
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)

    session: dict[str, Any] | None = None
    if cid:
        session, _ = _hydrate_or_load_session(
            cid,
            autonomy=autonomy,
            repo_root=root,
            state_db=st_p,
            ace_db=ace_p,
            create_if_missing=False,
        )

    eff_root = root or (session["repo_root"] if session else "") or (
        autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else ""
    )
    repo_id = ""
    if eff_root and os.path.isdir(eff_root):
        repo_id, _ = ace_common.ace_repo_id(eff_root)

    if session is None and ace_p.is_file():
        con = _open_admin_db(ace_p, ensure_ace_full=False)
        try:
            if repo_id:
                cur = con.execute(
                    "SELECT * FROM admin_sessions WHERE repo_id = ? ORDER BY updated_at DESC LIMIT 1",
                    (repo_id,),
                )
            else:
                cur = con.execute("SELECT * FROM admin_sessions ORDER BY updated_at DESC LIMIT 1")
            session = _row_to_dict(cur, cur.fetchone())
        except sqlite3.OperationalError:
            session = None
        finally:
            con.close()

    checkpoints: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    recoveries: list[dict[str, Any]] = []

    if ace_p.is_file():
        con = _open_admin_db(ace_p, ensure_ace_full=False)
        try:
            if cid:
                c_cur = con.execute(
                    "SELECT checkpoint_id, cid, repo_id, repo_root, kind, branch_id, label, "
                    "trigger_reason, git_head, file_count, total_bytes, status, created_at "
                    "FROM admin_checkpoints WHERE cid = ? OR (repo_id != '' AND repo_id = ?) "
                    "ORDER BY created_at DESC LIMIT ?",
                    (cid, repo_id, eff_limit),
                )
            elif repo_id:
                c_cur = con.execute(
                    "SELECT checkpoint_id, cid, repo_id, repo_root, kind, branch_id, label, "
                    "trigger_reason, git_head, file_count, total_bytes, status, created_at "
                    "FROM admin_checkpoints WHERE repo_id = ? ORDER BY created_at DESC LIMIT ?",
                    (repo_id, eff_limit),
                )
            else:
                c_cur = con.execute(
                    "SELECT checkpoint_id, cid, repo_id, repo_root, kind, branch_id, label, "
                    "trigger_reason, git_head, file_count, total_bytes, status, created_at "
                    "FROM admin_checkpoints ORDER BY created_at DESC LIMIT ?",
                    (eff_limit,),
                )
            for row in c_cur.fetchall():
                d = _row_to_dict(c_cur, row)
                if d:
                    checkpoints.append(d)

            if cid:
                d_cur = con.execute(
                    "SELECT * FROM admin_decisions WHERE cid = ? OR (repo_id != '' AND repo_id = ?) "
                    "ORDER BY created_at DESC LIMIT ?",
                    (cid, repo_id, eff_limit),
                )
            elif repo_id:
                d_cur = con.execute(
                    "SELECT * FROM admin_decisions WHERE repo_id = ? ORDER BY created_at DESC LIMIT ?",
                    (repo_id, eff_limit),
                )
            else:
                d_cur = con.execute(
                    "SELECT * FROM admin_decisions ORDER BY created_at DESC LIMIT ?",
                    (eff_limit,),
                )
            for row in d_cur.fetchall():
                d = _row_to_dict(d_cur, row)
                if d:
                    decisions.append(d)

            if cid:
                r_cur = con.execute(
                    "SELECT * FROM admin_recovery_log WHERE cid = ? OR (repo_id != '' AND repo_id = ?) "
                    "ORDER BY id DESC LIMIT ?",
                    (cid, repo_id, eff_limit),
                )
            elif repo_id:
                r_cur = con.execute(
                    "SELECT * FROM admin_recovery_log WHERE repo_id = ? ORDER BY id DESC LIMIT ?",
                    (repo_id, eff_limit),
                )
            else:
                r_cur = con.execute(
                    "SELECT * FROM admin_recovery_log ORDER BY id DESC LIMIT ?",
                    (eff_limit,),
                )
            for row in r_cur.fetchall():
                d = _row_to_dict(r_cur, row)
                if d:
                    recoveries.append(d)
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    verify_toolchain: dict[str, Any] | None = None
    if eff_root and os.path.isdir(eff_root):
        verify_toolchain = detect_verify_toolchain(eff_root, ace_db=str(ace_p))

    telemetry = {
        "auto_approved_count": int(session.get("auto_approved_count") or 0) if session else 0,
        "blocked_ops_count": int(session.get("blocked_ops_count") or 0) if session else 0,
        "edited_files_count": int(session.get("edited_files_count") or 0) if session else 0,
        "recovery_attempts": int(session.get("recovery_attempts") or 0) if session else 0,
        "consecutive_errors": int(session.get("consecutive_errors") or 0) if session else 0,
        "auto_nudge_count": int(session.get("auto_nudge_count") or 0) if session else 0,
        "phase": str(session.get("phase") or "PLAN") if session else "PLAN",
        "needs_verify": bool(session.get("needs_verify")) if session else False,
    }

    ultracode_snap = _build_compact_ultracode_status(
        cid=cid,
        root=eff_root,
        config_path=config_path,
        state_db=state_db,
        ace_db=ace_db,
        limit=eff_limit,
    )

    return {
        "ok": True,
        "version": ace_common.ACE_VERSION,
        "mode": autonomy["mode"],
        "autonomy": autonomy,
        "ultracode": ultracode_snap,
        "immutable_protected_paths": get_immutable_protected_paths(),
        "session": session,
        "verify_toolchain": verify_toolchain,
        "checkpoints": checkpoints,
        "decisions": decisions,
        "recoveries": recoveries,
        "telemetry": telemetry,
    }


def _build_compact_ultracode_status(
    *,
    cid: str = "",
    root: str = "",
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Build compact (~300-550 B) orthogonal UltraCode telemetry block for unified get_status()."""
    try:
        import ace_ultracode
        uc_full = ace_ultracode.get_ultracode_status(
            cid=cid,
            root=root,
            config_path=config_path,
            state_db=state_db,
            ace_db=ace_db,
            limit=limit,
        )
        uc_cfg = uc_full.get("config") or ace_common.load_ultracode_config(config_path)
        tel = uc_full.get("telemetry") or {}
    except Exception:
        uc_cfg = ace_common.load_ultracode_config(config_path)
        tel = {}

    return {
        "enabled": bool(uc_cfg.get("enabled", False)),
        "config_epoch": int(uc_cfg.get("config_epoch") or 1),
        "max_tier": str(uc_cfg.get("max_tier") or "T3"),
        "pinned_tier": str(uc_cfg.get("pinned_tier") or ""),
        "auto_complexity_routing": bool(uc_cfg.get("auto_complexity_routing", True)),
        "never_elevate_permissions": True,
        "tier": str(tel.get("tier") or uc_cfg.get("pinned_tier") or "T0"),
        "tier_score": int(tel.get("tier_score") or 0),
        "mission_id": str(tel.get("mission_id") or ""),
        "mission_goal": str(tel.get("mission_goal") or "")[:160],
        "criteria_done": int(tel.get("criteria_done") or 0),
        "criteria_total": int(tel.get("criteria_total") or 0),
        "active_workstreams": int(tel.get("active_workstreams") or 0),
        "active_hypotheses": int(tel.get("active_hypotheses") or 0),
        "reviews_count": int(tel.get("reviews_count") or 0),
        "oscillation_count": int(tel.get("oscillation_count") or 0),
        "reread_thrash_count": int(tel.get("reread_thrash_count") or 0),
        "consecutive_errors": int(tel.get("consecutive_errors") or 0),
        "pivot_required": bool(tel.get("pivot_required", False)),
        "pivot_reason": str(tel.get("pivot_reason") or "")[:120],
        "blind_spot_audit_count": int(tel.get("blind_spot_audit_count") or 0),
        "policy": {
            "anti_thrash_enabled": bool(uc_cfg.get("anti_thrash_enabled", True)),
            "blind_spot_audit_enabled": bool(uc_cfg.get("blind_spot_audit_enabled", True)),
            "max_blind_spot_audits_per_turn": int(uc_cfg.get("max_blind_spot_audits_per_turn", 1)),
            "workstream_lock_enforcement": bool(uc_cfg.get("workstream_lock_enforcement", True)),
            "smart_subagent_routing": bool(uc_cfg.get("smart_subagent_routing", True)),
        },
    }


def set_mode(
    mode: str,
    *,
    authorized_roots: list[str] | None = None,
    protected_paths: list[str] | None = None,
    updated_by: str = "cli",
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Switch active autonomy mode with Workspace Ownership Contract validation and dual-store persistence."""
    m = str(mode or "").strip().lower()
    if m not in VALID_MODES:
        return {"ok": False, "error": f"Invalid mode {mode!r}; expected one of {', '.join(VALID_MODES)}."}

    autonomy = ace_common.load_autonomy_config(config_path)

    if authorized_roots is not None:
        validated_roots: list[str] = []
        seen: set[str] = set()
        for raw in authorized_roots:
            ok, real_r, err = _validate_authorized_root(raw)
            if not ok:
                return {"ok": False, "error": f"SEC-11B: {err}"}
            rk = ace_common.norm_path_key(real_r)
            if rk not in seen:
                seen.add(rk)
                validated_roots.append(real_r)
        autonomy["authorized_roots"] = validated_roots

    if protected_paths is not None:
        cleaned_p: list[str] = []
        seen_p: set[str] = set()
        for raw_p in protected_paths:
            sp = str(raw_p or "").strip()
            if not sp:
                continue
            ok_p, err_p = ace_common.validate_safe_rel_or_abs_path(sp, allow_abs=True, reject_tilde=True)
            if not ok_p:
                return {"ok": False, "error": f"Invalid protected_path ({err_p}): {sp}"}
            ab = os.path.abspath(sp)
            pk = ace_common.norm_path_key(ab)
            if pk not in seen_p:
                seen_p.add(pk)
                cleaned_p.append(ab)
        autonomy["protected_paths"] = cleaned_p

    autonomy["mode"] = m
    autonomy["forbid_os_elevation"] = True
    autonomy["contract_epoch"] = int(autonomy.get("contract_epoch") or 1) + 1
    if m == "admin":
        autonomy["activated_at"] = int(time.time())
        autonomy["activated_by"] = str(updated_by or "cli")[:64]

    saved = _persist_autonomy_dual_store(
        autonomy,
        updated_by=updated_by,
        config_path=config_path,
        state_db=state_db,
        ace_db=ace_db,
    )
    return {
        "ok": True,
        "mode": saved["mode"],
        "contract_epoch": saved["contract_epoch"],
        "autonomy": saved,
    }


def set_scope(
    *,
    authorized_roots: list[str] | None = None,
    add_roots: list[str] | None = None,
    remove_roots: list[str] | None = None,
    protected_paths: list[str] | None = None,
    add_protected: list[str] | None = None,
    remove_protected: list[str] | None = None,
    allow_local_git: bool | None = None,
    require_consent_for_external_push: bool | None = None,
    auto_checkpoint_enabled: bool | None = None,
    max_auto_recovery_attempts: int | None = None,
    auto_verify_toolchain: bool | None = None,
    max_auto_nudges_per_turn: int | None = None,
    forbid_os_elevation: bool | None = None,
    updated_by: str = "cli",
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Update workspace scope and policy settings fail-closed; forbid_os_elevation=False is rejected."""
    if forbid_os_elevation is False:
        return {
            "ok": False,
            "error": "SEC-11A: forbid_os_elevation is an immutable invariant and cannot be disabled.",
        }

    autonomy = ace_common.load_autonomy_config(config_path)
    cur_roots: list[str] = list(autonomy["authorized_roots"])

    if authorized_roots is not None:
        new_roots: list[str] = []
        seen: set[str] = set()
        for raw in authorized_roots:
            ok, real_r, err = _validate_authorized_root(raw)
            if not ok:
                return {"ok": False, "error": f"SEC-11B: {err}"}
            rk = ace_common.norm_path_key(real_r)
            if rk not in seen:
                seen.add(rk)
                new_roots.append(real_r)
        cur_roots = new_roots

    if add_roots:
        seen = {ace_common.norm_path_key(r) for r in cur_roots}
        for raw in add_roots:
            ok, real_r, err = _validate_authorized_root(raw)
            if not ok:
                return {"ok": False, "error": f"SEC-11B: {err}"}
            rk = ace_common.norm_path_key(real_r)
            if rk not in seen:
                seen.add(rk)
                cur_roots.append(real_r)

    if remove_roots:
        rm_keys: set[str] = set()
        for raw in remove_roots:
            s = str(raw or "").strip()
            if s:
                rm_keys.add(ace_common.norm_path_key(s))
                try:
                    rm_keys.add(ace_common.norm_path_key(os.path.realpath(os.path.abspath(s))))
                except OSError:
                    pass
        cur_roots = [r for r in cur_roots if ace_common.norm_path_key(r) not in rm_keys]

    autonomy["authorized_roots"] = cur_roots

    cur_prot: list[str] = list(autonomy["protected_paths"])
    if protected_paths is not None:
        cleaned_p: list[str] = []
        seen_p: set[str] = set()
        for raw_p in protected_paths:
            sp = str(raw_p or "").strip()
            if not sp:
                continue
            ok_p, err_p = ace_common.validate_safe_rel_or_abs_path(sp, allow_abs=True, reject_tilde=True)
            if not ok_p:
                return {"ok": False, "error": f"Invalid protected_path ({err_p}): {sp}"}
            ab = os.path.abspath(sp)
            pk = ace_common.norm_path_key(ab)
            if pk not in seen_p:
                seen_p.add(pk)
                cleaned_p.append(ab)
        cur_prot = cleaned_p

    if add_protected:
        seen_p = {ace_common.norm_path_key(p) for p in cur_prot}
        for raw_p in add_protected:
            sp = str(raw_p or "").strip()
            if not sp:
                continue
            ok_p, err_p = ace_common.validate_safe_rel_or_abs_path(sp, allow_abs=True, reject_tilde=True)
            if not ok_p:
                return {"ok": False, "error": f"Invalid protected_path ({err_p}): {sp}"}
            ab = os.path.abspath(sp)
            pk = ace_common.norm_path_key(ab)
            if pk not in seen_p:
                seen_p.add(pk)
                cur_prot.append(ab)

    if remove_protected:
        rm_pk = {ace_common.norm_path_key(p) for p in remove_protected if str(p or "").strip()}
        cur_prot = [p for p in cur_prot if ace_common.norm_path_key(p) not in rm_pk]

    autonomy["protected_paths"] = cur_prot

    if allow_local_git is not None:
        autonomy["allow_local_git"] = bool(allow_local_git)
    if require_consent_for_external_push is not None:
        autonomy["require_consent_for_external_push"] = bool(require_consent_for_external_push)
    if auto_checkpoint_enabled is not None:
        autonomy["auto_checkpoint_enabled"] = bool(auto_checkpoint_enabled)
    if max_auto_recovery_attempts is not None:
        autonomy["max_auto_recovery_attempts"] = max(1, min(10, int(max_auto_recovery_attempts)))
    if auto_verify_toolchain is not None:
        autonomy["auto_verify_toolchain"] = bool(auto_verify_toolchain)
    if max_auto_nudges_per_turn is not None:
        autonomy["max_auto_nudges_per_turn"] = max(0, min(4, int(max_auto_nudges_per_turn)))

    autonomy["forbid_os_elevation"] = True
    autonomy["contract_epoch"] = int(autonomy.get("contract_epoch") or 1) + 1

    saved = _persist_autonomy_dual_store(
        autonomy,
        updated_by=updated_by,
        config_path=config_path,
        state_db=state_db,
        ace_db=ace_db,
    )
    return {
        "ok": True,
        "contract_epoch": saved["contract_epoch"],
        "autonomy": saved,
    }


def _store_blob(blobs_dir: Path, data: bytes) -> tuple[str, bool]:
    sha = hashlib.sha256(data).hexdigest()
    blob_path = blobs_dir / sha[:2] / sha
    compressed = len(data) > _BLOB_COMPRESS_THRESHOLD
    if not blob_path.is_file():
        payload = (_BLOB_MAGIC_ZLIB + zlib.compress(data, level=6)) if compressed else (_BLOB_MAGIC_RAW + data)
        _atomic_write_bytes(blob_path, payload)
    return sha, compressed


def _read_blob(blobs_dir: Path, sha: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{64}", str(sha or "").lower()):
        raise ValueError(f"Invalid blob sha256: {sha!r}")
    blob_path = blobs_dir / sha[:2] / sha
    raw = blob_path.read_bytes()
    if raw.startswith(_BLOB_MAGIC_ZLIB):
        data = zlib.decompress(raw[4:])
    elif raw.startswith(_BLOB_MAGIC_RAW):
        data = raw[4:]
    else:
        data = raw
    actual_sha = hashlib.sha256(data).hexdigest()
    if actual_sha != sha:
        raise ValueError(f"Checkpoint blob integrity mismatch for {sha[:12]} (got {actual_sha[:12]})")
    return data


def _is_under_any_root(target_path: str, roots: list[str]) -> bool:
    if not roots:
        return False
    tk = ace_common.norm_path_key(target_path)
    for rt in roots:
        if _is_subpath_or_eq(tk, ace_common.norm_path_key(rt)):
            return True
    return False


def _prune_checkpoints(
    ace_p: Path,
    st_p: Path,
    blobs_dir: Path,
    repo_id: str,
    retention_max: int,
    max_bytes_mb: int,
) -> None:
    con = _open_admin_db(ace_p, ensure_ace_full=False)
    pruned_ids: list[str] = []
    live_shas: set[str] = set()
    try:
        rows = con.execute(
            "SELECT checkpoint_id, status, manifest_json FROM admin_checkpoints "
            "WHERE repo_id = ? AND status != 'pruned' ORDER BY created_at DESC",
            (repo_id,),
        ).fetchall()
        if len(rows) > retention_max:
            pruned_ids = [str(r[0]) for r in rows[retention_max:]]
            def _tx() -> None:
                con.executemany(
                    "UPDATE admin_checkpoints SET status = 'pruned' WHERE checkpoint_id = ?",
                    [(cid_p,) for cid_p in pruned_ids],
                )
            ace_common.sqlite_write_immediate(con, ace_p, _tx)

        # Collect referenced shas across all non-pruned checkpoints for optional blob disk cap
        if blobs_dir.is_dir():
            total_blob_bytes = 0
            blob_files: list[tuple[float, int, Path]] = []
            for root_d, _dirs, fnames in os.walk(blobs_dir):
                for fn in fnames:
                    fp = Path(root_d) / fn
                    try:
                        st = fp.stat()
                        total_blob_bytes += st.st_size
                        blob_files.append((st.st_mtime, st.st_size, fp))
                    except OSError:
                        pass
            budget_bytes = max(8, int(max_bytes_mb)) * 1024 * 1024
            if total_blob_bytes > budget_bytes:
                all_live = con.execute(
                    "SELECT manifest_json FROM admin_checkpoints WHERE status != 'pruned'"
                ).fetchall()
                for (mj,) in all_live:
                    try:
                        mf = json.loads(mj or "{}")
                        for finfo in (mf.get("files") or {}).values():
                            s = str(finfo.get("sha256") or "")
                            if s:
                                live_shas.add(s)
                    except Exception:
                        pass
                blob_files.sort(key=lambda x: x[0])
                for _mt, fsz, fp in blob_files:
                    if total_blob_bytes <= budget_bytes:
                        break
                    if fp.name not in live_shas:
                        try:
                            fp.unlink()
                            total_blob_bytes -= fsz
                        except OSError:
                            pass
    except Exception:
        pass
    finally:
        con.close()

    if pruned_ids and st_p.is_file():
        try:
            scon = _open_admin_db(st_p, ensure_ace_full=False)
            try:
                def _tx2() -> None:
                    scon.executemany(
                        "UPDATE admin_checkpoints SET status = 'pruned' WHERE checkpoint_id = ?",
                        [(cid_p,) for cid_p in pruned_ids],
                    )
                ace_common.sqlite_write_immediate(scon, st_p, _tx2)
            finally:
                scon.close()
        except Exception:
            pass


def create_checkpoint(
    repo_root: str,
    cid: str = "",
    label: str = "manual",
    trigger_reason: str = "manual",
    paths: list[str] | None = None,
    kind: str = "sha256_snapshot",
    *,
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Create a Tier A (sha256_snapshot) or Tier B (cow_branch) checkpoint with dual-store logging."""
    t0 = time.perf_counter()
    if kind not in ("sha256_snapshot", "cow_branch"):
        return {"ok": False, "error": f"Invalid checkpoint kind: {kind!r}"}
    if not repo_root or not os.path.isdir(repo_root):
        return {"ok": False, "error": f"repo_root does not exist or is not a directory: {repo_root}"}
    if _has_reparse_in_chain(repo_root):
        return {"ok": False, "error": f"SEC-11B: reparse point rejected for checkpoint root: {repo_root}"}

    real_root = os.path.realpath(os.path.abspath(repo_root))
    autonomy = ace_common.load_autonomy_config(config_path)
    if autonomy["mode"] == "admin" and autonomy["authorized_roots"]:
        if not _is_under_any_root(real_root, autonomy["authorized_roots"]):
            return {"ok": False, "error": f"SEC-11B: checkpoint repo_root outside authorized_roots: {real_root}"}

    repo_id, _canon_root = ace_common.ace_repo_id(real_root)
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    blobs_dir = _resolve_blobs_dir(ace_p)
    chk_id = f"chk_{uuid.uuid4().hex[:10]}"
    now = int(time.time())
    git_head = ace_common.read_git_head_fast(real_root)
    branch_id = ""
    storage_dir = str(blobs_dir)
    manifest: dict[str, Any] = {
        "version": 1,
        "repo_root": real_root,
        "files": {},
        "snapshot_mode": "explicit" if paths else "workspace",
        "known_files": [],
    }
    file_count = 0
    total_bytes = 0
    skipped_large_files: list[str] = []
    chk_status = "clean"

    if kind == "cow_branch":
        try:
            import ace_branch
            br = ace_branch.create_branch(
                real_root,
                goal=label or "admin_checkpoint",
                mode="implement",
                target_files=paths,
                force_cow=True,
                root_cid=cid,
            )
            branch_id = str(br.get("branch_id") or "")
            storage_dir = str(br.get("jail_root") or "")
            file_count = len(paths or [])
            chk_status = "active"
            manifest["branch_id"] = branch_id
        except Exception as exc:
            return {"ok": False, "error": f"cow_branch checkpoint failed: {exc}"}
    else:
        files_map: dict[str, dict[str, Any]] = {}
        _, walked = ace_common.compute_repo_fingerprint(real_root)
        known_files = [rel for rel, _mt, _sz in walked]
        manifest["known_files"] = known_files[:2000]

        if paths:
            rel_targets: list[str] = []
            seen_rel: set[str] = set()
            for raw_p in paths:
                sp = str(raw_p or "").strip()
                if not sp:
                    continue
                ok_p, err_p = ace_common.validate_safe_rel_or_abs_path(sp, allow_abs=True, reject_tilde=True)
                if not ok_p:
                    return {"ok": False, "error": f"SEC-11B: unsafe checkpoint path ({err_p}): {sp}"}
                abs_p = os.path.abspath(sp) if os.path.isabs(sp) else os.path.abspath(os.path.join(real_root, sp))
                if _has_reparse_in_chain(abs_p):
                    return {"ok": False, "error": f"SEC-11B: reparse point rejected in checkpoint path: {sp}"}
                real_p = os.path.realpath(abs_p) if os.path.lexists(abs_p) else abs_p
                if not _is_subpath_or_eq(ace_common.norm_path_key(real_p), ace_common.norm_path_key(real_root)):
                    return {"ok": False, "error": f"SEC-11B: checkpoint path outside repo_root: {sp}"}
                rel = os.path.relpath(real_p, real_root).replace("\\", "/")
                if rel not in seen_rel and rel != ".":
                    seen_rel.add(rel)
                    rel_targets.append(rel)

            for rel in rel_targets:
                abs_f = os.path.join(real_root, rel.replace("/", os.sep))
                if not os.path.lexists(abs_f):
                    files_map[rel] = {"existed": False}
                    continue
                if ace_common.is_reparse_or_link(abs_f) or not os.path.isfile(abs_f):
                    continue
                st = os.stat(abs_f)
                if st.st_size > _MAX_SNAPSHOT_FILE_BYTES:
                    skipped_large_files.append(rel)
                    continue
                data = Path(abs_f).read_bytes()
                sha, comp = _store_blob(blobs_dir, data)
                files_map[rel] = {
                    "existed": True,
                    "sha256": sha,
                    "size": len(data),
                    "compressed": comp,
                    "mtime_ns": int(st.st_mtime_ns),
                }
                total_bytes += len(data)
        else:
            for rel, mtime_ns, fsz in walked:
                if len(files_map) >= _MAX_SNAPSHOT_FILES:
                    break
                if fsz > _MAX_SNAPSHOT_FILE_BYTES or (total_bytes + fsz) > _MAX_SNAPSHOT_TOTAL_BYTES:
                    skipped_large_files.append(rel)
                    continue
                abs_f = os.path.join(real_root, rel.replace("/", os.sep))
                if ace_common.is_reparse_or_link(abs_f) or not os.path.isfile(abs_f):
                    continue
                try:
                    data = Path(abs_f).read_bytes()
                except OSError:
                    continue
                sha, comp = _store_blob(blobs_dir, data)
                files_map[rel] = {
                    "existed": True,
                    "sha256": sha,
                    "size": len(data),
                    "compressed": comp,
                    "mtime_ns": int(mtime_ns),
                }
                total_bytes += len(data)

        manifest["files"] = files_map
        if skipped_large_files:
            manifest["skipped_large_files"] = skipped_large_files[:100]
        file_count = len(files_map)

    manifest_json_str = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
    row_tuple = (
        chk_id, cid, repo_id, real_root, kind, branch_id,
        str(label or "manual")[:120], str(trigger_reason or "manual")[:120],
        git_head, manifest_json_str, storage_dir, int(file_count),
        int(total_bytes), chk_status, now,
    )

    def _insert_chk(db_p: Path, *, full: bool) -> None:
        con = _open_admin_db(db_p, ensure_ace_full=full)
        try:
            def _tx() -> None:
                con.execute(
                    """
                    INSERT OR REPLACE INTO admin_checkpoints(
                        checkpoint_id, cid, repo_id, repo_root, kind, branch_id, label,
                        trigger_reason, git_head, manifest_json, storage_dir, file_count,
                        total_bytes, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    row_tuple,
                )
            ace_common.sqlite_write_immediate(con, db_p, _tx)
        finally:
            con.close()

    _insert_chk(ace_p, full=True)
    try:
        _insert_chk(st_p, full=False)
    except Exception:
        pass

    if cid:
        sess, _ = _hydrate_or_load_session(
            cid,
            autonomy=autonomy,
            repo_root=real_root,
            state_db=st_p,
            ace_db=ace_p,
            create_if_missing=True,
        )
        if sess is not None:
            sess["repo_id"] = repo_id
            sess["repo_root"] = real_root
            sess["active_checkpoint_id"] = chk_id
            if trigger_reason != "pre_rollback" and (
                int(sess.get("consecutive_errors") or 0) == 0 or not sess.get("last_good_checkpoint_id")
            ):
                sess["last_good_checkpoint_id"] = chk_id
            _save_session_dual(sess, state_db=st_p, ace_db=ace_p)

    _prune_checkpoints(
        ace_p,
        st_p,
        blobs_dir,
        repo_id,
        retention_max=int(autonomy["checkpoint_retention_max"]),
        max_bytes_mb=int(autonomy["checkpoint_max_bytes_mb"]),
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "checkpoint_id": chk_id,
        "kind": kind,
        "file_count": file_count,
        "total_bytes": total_bytes,
        "branch_id": branch_id,
        "skipped_large_files": skipped_large_files,
        "elapsed_ms": elapsed_ms,
    }


def _record_file_mutations_ace(ace_p: Path, abs_paths: list[str], cid: str = "") -> None:
    if not abs_paths:
        return
    now_ns = time.time_ns()
    con = _open_admin_db(ace_p, ensure_ace_full=True)
    try:
        def _tx() -> None:
            con.execute(
                "CREATE TABLE IF NOT EXISTS file_mutations ("
                "  norm_path TEXT PRIMARY KEY,"
                "  mutated_at_ns INTEGER NOT NULL,"
                "  cid TEXT NOT NULL DEFAULT ''"
                ")"
            )
            con.executemany(
                "INSERT INTO file_mutations(norm_path, mutated_at_ns, cid) VALUES (?, ?, ?) "
                "ON CONFLICT(norm_path) DO UPDATE SET mutated_at_ns=excluded.mutated_at_ns, cid=excluded.cid",
                [(ace_common.norm_path_key(p), now_ns, cid) for p in abs_paths if p],
            )
        ace_common.sqlite_write_immediate(con, ace_p, _tx)
    finally:
        con.close()


def rollback_checkpoint(
    checkpoint_id: str,
    cid: str = "",
    include_new_files: bool = False,
    *,
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Atomically restore a checkpoint after taking a reversible pre-rollback safety snapshot."""
    if not checkpoint_id:
        return {"ok": False, "error": "checkpoint_id is required"}

    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    autonomy = ace_common.load_autonomy_config(config_path)

    chk_row: dict[str, Any] | None = None
    for db_cand in (ace_p, st_p):
        if not db_cand.is_file():
            continue
        con = _open_admin_db(db_cand, ensure_ace_full=False)
        try:
            cur = con.execute("SELECT * FROM admin_checkpoints WHERE checkpoint_id = ?", (checkpoint_id,))
            chk_row = _row_to_dict(cur, cur.fetchone())
        finally:
            con.close()
        if chk_row is not None:
            break

    if chk_row is None:
        return {"ok": False, "error": f"Checkpoint not found: {checkpoint_id}"}

    repo_root = str(chk_row.get("repo_root") or "")
    if not repo_root or not os.path.isdir(repo_root):
        return {"ok": False, "error": f"Checkpoint repo_root missing: {repo_root}"}
    if _has_reparse_in_chain(repo_root):
        return {"ok": False, "error": f"SEC-11B: reparse point detected on rollback root: {repo_root}"}

    real_root = os.path.realpath(os.path.abspath(repo_root))
    if autonomy["mode"] == "admin" and autonomy["authorized_roots"]:
        if not _is_under_any_root(real_root, autonomy["authorized_roots"]):
            return {"ok": False, "error": f"SEC-11B: rollback root outside authorized_roots: {real_root}"}

    eff_cid = cid or str(chk_row.get("cid") or "")
    kind = str(chk_row.get("kind") or "sha256_snapshot")
    manifest: dict[str, Any] = {}
    try:
        manifest = json.loads(str(chk_row.get("manifest_json") or "{}"))
    except Exception:
        manifest = {}

    files_map = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
    snap_paths = list(files_map.keys()) if (kind == "sha256_snapshot" and files_map and not include_new_files) else None

    # Pre-rollback safety snapshot so even rollback is 100% reversible
    pre_res = create_checkpoint(
        real_root,
        cid=eff_cid,
        label=f"pre_rollback_{checkpoint_id}",
        trigger_reason="pre_rollback",
        paths=snap_paths,
        kind="sha256_snapshot",
        config_path=config_path,
        state_db=state_db,
        ace_db=ace_db,
    )
    pre_chk_id = str(pre_res.get("checkpoint_id") or "") if pre_res.get("ok") else ""

    restored_files: list[str] = []
    removed_files: list[str] = []
    mutated_abs: list[str] = []

    if kind == "cow_branch":
        branch_id = str(chk_row.get("branch_id") or "")
        if not branch_id:
            return {"ok": False, "error": f"cow_branch checkpoint missing branch_id: {checkpoint_id}"}
        try:
            import ace_branch
            br = ace_branch.get_branch(branch_id)
            if br and br.get("status") == "merged":
                rv = ace_branch.revert_branch(branch_id, force=True)
                if not rv.get("ok"):
                    return {"ok": False, "error": str(rv.get("error") or "revert_branch failed")}
                restored_files = list(rv.get("reverted_files") or [])
            else:
                ab = ace_branch.abandon_branch(branch_id, reason=f"rollback {checkpoint_id}")
                if not ab.get("ok"):
                    return {"ok": False, "error": str(ab.get("error") or "abandon_branch failed")}
        except Exception as exc:
            return {"ok": False, "error": f"cow_branch rollback failed: {exc}"}
    else:
        blobs_dir = Path(str(chk_row.get("storage_dir") or ""))
        if not blobs_dir.is_dir():
            blobs_dir = _resolve_blobs_dir(ace_p)

        def _rb_err(msg: str) -> dict[str, Any]:
            return {
                "ok": False,
                "error": msg,
                "pre_rollback_checkpoint_id": pre_chk_id,
                "restored_files": restored_files,
                "removed_files": removed_files,
            }

        # Phase 1 (P1-2 Atomic Pre-Flight): validate ALL paths & verify ALL SHA-256 blobs in memory
        # BEFORE mutating or unlinking a single file on disk!
        planned_writes: list[tuple[str, str, bytes]] = []
        planned_unlinks: list[tuple[str, str]] = []

        for rel, finfo in sorted(files_map.items()):
            ok_p, err_p = ace_common.validate_safe_rel_or_abs_path(rel, allow_abs=False, reject_tilde=True)
            if not ok_p:
                return _rb_err(f"SEC-11B: unsafe manifest path ({err_p}): {rel}")
            target_abs = os.path.abspath(os.path.join(real_root, rel.replace("/", os.sep)))
            if not _is_subpath_or_eq(ace_common.norm_path_key(target_abs), ace_common.norm_path_key(real_root)):
                return _rb_err(f"SEC-11B: target escapes repo_root: {rel}")
            if _has_reparse_in_chain(target_abs):
                return _rb_err(f"SEC-11B: reparse/junction blocked during rollback: {rel}")
            if _matches_protected_path(target_abs, autonomy["protected_paths"]):
                return _rb_err(f"SEC-11C: refusing rollback onto protected path: {rel}")

            if not finfo.get("existed", True):
                if os.path.lexists(target_abs):
                    if ace_common.is_reparse_or_link(target_abs):
                        return _rb_err(f"SEC-11B: refusing unlink on reparse target: {rel}")
                    planned_unlinks.append((rel, target_abs))
            else:
                sha = str(finfo.get("sha256") or "")
                try:
                    data = _read_blob(blobs_dir, sha)
                except Exception as exc:
                    return _rb_err(f"Failed to restore blob for {rel}: {exc}")
                planned_writes.append((rel, target_abs, data))

        if include_new_files:
            known_set = set(files_map.keys()) | set(manifest.get("known_files") or [])
            _, cur_walked = ace_common.compute_repo_fingerprint(real_root)
            for rel, _mt, _sz in cur_walked:
                if rel in known_set:
                    continue
                ok_p, _ = ace_common.validate_safe_rel_or_abs_path(rel, allow_abs=False, reject_tilde=True)
                if not ok_p:
                    continue
                target_abs = os.path.abspath(os.path.join(real_root, rel.replace("/", os.sep)))
                if not _is_subpath_or_eq(ace_common.norm_path_key(target_abs), ace_common.norm_path_key(real_root)):
                    continue
                if _has_reparse_in_chain(target_abs) or ace_common.is_reparse_or_link(target_abs):
                    continue
                if os.path.isfile(target_abs):
                    planned_unlinks.append((rel, target_abs))

        # Phase 2: Commit verified writes & unlinks, always invalidating caches if any disk write occurred
        try:
            for rel, target_abs, data in planned_writes:
                _atomic_write_bytes(Path(target_abs), data)
                restored_files.append(rel)
                mutated_abs.append(target_abs)
            for rel, target_abs in planned_unlinks:
                if os.path.lexists(target_abs):
                    os.unlink(target_abs)
                    removed_files.append(rel)
                    mutated_abs.append(target_abs)
        except Exception as exc:
            return _rb_err(f"Disk commit error during rollback: {exc}")
        finally:
            if mutated_abs:
                try:
                    reg = ace_common.get_hot_repo_registry()
                    for slot in (
                        ace_common.SLOT_MANIFEST_DATA,
                        ace_common.SLOT_MANIFEST_MD,
                        ace_common.SLOT_MANIFEST_SNAP,
                        ace_common.SLOT_VERIFY_GT,
                        ace_common.SLOT_WORLD_SNAP_META,
                    ):
                        reg.invalidate(real_root, slot)
                except Exception:
                    pass
                try:
                    ace_common.notify_repo_paths_changed(real_root, restored_files + removed_files)
                except Exception:
                    pass
                try:
                    _record_file_mutations_ace(ace_p, mutated_abs, cid=eff_cid or checkpoint_id)
                except Exception:
                    pass

    now = int(time.time())
    repo_id = str(chk_row.get("repo_id") or "")

    def _mark_rolled_back(db_p: Path, *, full: bool) -> None:
        con = _open_admin_db(db_p, ensure_ace_full=full)
        try:
            def _tx() -> None:
                con.execute(
                    "UPDATE admin_checkpoints SET status = 'rolled_back' WHERE checkpoint_id = ?",
                    (checkpoint_id,),
                )
                con.execute(
                    """
                    INSERT INTO admin_recovery_log(
                        cid, repo_id, attempt_no, error_sig, error_kind, error_excerpt,
                        action_taken, checkpoint_id, outcome, created_at
                    ) VALUES (?, ?, 0, '', 'rollback', ?, 'rollback_checkpoint', ?, 'recovered', ?)
                    """,
                    (
                        eff_cid,
                        repo_id,
                        f"restored={len(restored_files)} removed={len(removed_files)}",
                        checkpoint_id,
                        now,
                    ),
                )
            ace_common.sqlite_write_immediate(con, db_p, _tx)
        finally:
            con.close()

    _mark_rolled_back(ace_p, full=True)
    try:
        _mark_rolled_back(st_p, full=False)
    except Exception:
        pass

    return {
        "ok": True,
        "checkpoint_id": checkpoint_id,
        "pre_rollback_checkpoint_id": pre_chk_id,
        "restored_files": restored_files,
        "removed_files": removed_files,
    }


def record_decision(
    cid: str,
    repo_root: str,
    title: str,
    choice: str,
    alternatives: list[str] | None = None,
    rationale: str = "",
    affected_files: list[str] | None = None,
    checkpoint_id: str = "",
    reversible: bool = True,
    *,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Record an auditable autonomous decision linked to a reversible checkpoint."""
    title_s = str(title or "").strip()
    choice_s = str(choice or "").strip()
    if not title_s or not choice_s:
        return {"ok": False, "error": "title and choice are required"}

    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    repo_id = ""
    if repo_root and os.path.isdir(repo_root):
        repo_id, _ = ace_common.ace_repo_id(repo_root)

    eff_chk = str(checkpoint_id or "").strip()
    if not eff_chk and cid:
        sess = _read_session_from_db(st_p, cid) or _read_session_from_db(ace_p, cid)
        if sess:
            eff_chk = str(sess.get("active_checkpoint_id") or sess.get("last_good_checkpoint_id") or "")

    dec_id = f"dec_{uuid.uuid4().hex[:10]}"
    now = int(time.time())
    row = (
        dec_id,
        str(cid or ""),
        repo_id,
        title_s[:240],
        choice_s[:240],
        json.dumps([str(a).strip()[:120] for a in (alternatives or [])[:8]], ensure_ascii=False),
        str(rationale or "").strip()[:400],
        json.dumps([str(f).strip()[:200] for f in (affected_files or [])[:20]], ensure_ascii=False),
        eff_chk,
        1 if reversible else 0,
        "active",
        now,
    )

    def _insert_dec(db_p: Path, *, full: bool) -> None:
        con = _open_admin_db(db_p, ensure_ace_full=full)
        try:
            def _tx() -> None:
                con.execute(
                    """
                    INSERT OR REPLACE INTO admin_decisions(
                        decision_id, cid, repo_id, title, choice, alternatives_json,
                        rationale, affected_files_json, checkpoint_id, reversible, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    row,
                )
            ace_common.sqlite_write_immediate(con, db_p, _tx)
        finally:
            con.close()

    _insert_dec(ace_p, full=True)
    try:
        _insert_dec(st_p, full=False)
    except Exception:
        pass

    return {
        "ok": True,
        "decision_id": dec_id,
        "checkpoint_id": eff_chk,
        "created_at": now,
    }


def _is_allowlisted_verify_recipe(cmd: str) -> bool:
    low = str(cmd or "").strip().lower()
    if not low or any(ch in low for ch in (";", "&&", "||", "|", "`", "$(")):
        return False
    return any(h in low for h in _VERIFY_ALLOWLIST_HINTS)


def _gradlew_wrapper_intact(root: Path) -> bool:
    gw = root / "gradlew.bat"
    if not gw.is_file() or ace_common.is_reparse_or_link(gw):
        return False
    props = root / "gradle" / "wrapper" / "gradle-wrapper.properties"
    if props.is_file() and ace_common.is_reparse_or_link(props):
        return False
    try:
        head = gw.read_text(encoding="utf-8", errors="replace")[:4096].lower()
    except OSError:
        return False
    if "powershell" in head or "invoke-expression" in head or "certutil" in head:
        return False
    return "gradle" in head or props.is_file()


def detect_verify_toolchain(
    repo_root: str,
    *,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Pure-filesystem + World Model 2.0 verify command detector (< 2 ms, zero subprocesses)."""
    if not repo_root or not os.path.isdir(repo_root):
        return {"cmd": "", "kind": "none", "source": "none", "confidence": "none"}

    root = Path(os.path.abspath(repo_root))
    ace_p = _resolve_ace_db_path(ace_db)

    # 1. World Model 2.0 repo_world_snapshots.recipes_json
    if ace_p.is_file():
        try:
            repo_id, _ = ace_common.ace_repo_id(root)
            con = ace_common.open_sqlite_wal(ace_p, init_wal=False, timeout=2.0)
            try:
                row = con.execute(
                    "SELECT recipes_json FROM repo_world_snapshots WHERE repo_id = ?",
                    (repo_id,),
                ).fetchone()
            finally:
                con.close()
            if row and row[0]:
                recipes = json.loads(row[0])
                if isinstance(recipes, list):
                    for item in recipes:
                        cmd_cand = ""
                        if isinstance(item, str):
                            cmd_cand = item.strip()
                        elif isinstance(item, dict):
                            cmd_cand = str(item.get("cmd") or item.get("command") or "").strip()
                        if _is_allowlisted_verify_recipe(cmd_cand):
                            return {
                                "cmd": cmd_cand,
                                "kind": "world_recipe",
                                "source": "world_model",
                                "confidence": "high",
                            }
        except Exception:
            pass

    try:
        root_names = {ent.name.lower(): ent.name for ent in os.scandir(root)}
    except OSError:
        return {"cmd": "", "kind": "none", "source": "none", "confidence": "none"}

    # 2. Python (pytest / unittest)
    has_pytest = "pytest.ini" in root_names or "conftest.py" in root_names
    if not has_pytest and "pyproject.toml" in root_names:
        try:
            pp_txt = (root / root_names["pyproject.toml"]).read_text(encoding="utf-8", errors="replace")[:8192]
            if "pytest" in pp_txt.lower():
                has_pytest = True
        except OSError:
            pass
    has_tests_dir = (root / "tests").is_dir()
    has_test_py = any(fn.startswith("test_") and fn.endswith(".py") for fn in root_names)
    if not has_pytest and has_tests_dir:
        try:
            with os.scandir(root / "tests") as it:
                for ent in it:
                    if ent.name.lower().startswith("test_") and ent.name.lower().endswith(".py"):
                        has_pytest = True
                        break
        except OSError:
            pass
    if has_pytest:
        return {"cmd": "python -m pytest -q", "kind": "python_pytest", "source": "filesystem", "confidence": "high"}
    if has_tests_dir or has_test_py:
        return {"cmd": "python -m unittest discover -q", "kind": "python_unittest", "source": "filesystem", "confidence": "medium"}

    # 3. Rust
    if "cargo.toml" in root_names:
        return {"cmd": "cargo test", "kind": "rust_cargo", "source": "filesystem", "confidence": "high"}

    # 4. Go
    if "go.mod" in root_names:
        return {"cmd": "go test ./...", "kind": "go_test", "source": "filesystem", "confidence": "high"}

    # 5. TypeScript / JavaScript
    has_tsconfig = "tsconfig.json" in root_names
    if "package.json" in root_names:
        try:
            pkg = json.loads((root / root_names["package.json"]).read_text(encoding="utf-8-sig"))
            scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
            test_sc = str((scripts or {}).get("test") or "").strip() if isinstance(scripts, dict) else ""
            if test_sc and "no test specified" not in test_sc.lower():
                return {"cmd": "npm test", "kind": "node_npm", "source": "filesystem", "confidence": "high"}
        except Exception:
            pass
    if has_tsconfig:
        return {"cmd": "npx tsc --noEmit", "kind": "typescript_tsc", "source": "filesystem", "confidence": "high"}

    # 6. Java (Gradle / Maven)
    if any(k in root_names for k in ("gradlew.bat", "build.gradle", "build.gradle.kts")):
        if _gradlew_wrapper_intact(root):
            return {"cmd": r".\gradlew.bat test", "kind": "java_gradle", "source": "filesystem", "confidence": "high"}
    if "pom.xml" in root_names:
        return {"cmd": "mvn test", "kind": "java_maven", "source": "filesystem", "confidence": "high"}

    # 7. C# (.NET)
    if any(fn.endswith((".csproj", ".sln")) for fn in root_names):
        return {"cmd": "dotnet test --no-restore", "kind": "dotnet", "source": "filesystem", "confidence": "high"}

    # 8. C++ (CMake + CTest)
    if "cmakelists.txt" in root_names and (root / "build" / "CTestTestfile.cmake").is_file():
        return {
            "cmd": "ctest --test-dir build --output-on-failure",
            "kind": "cpp_cmake",
            "source": "filesystem",
            "confidence": "high",
        }

    # 9. Fallback: python -m py_compile if .py files exist
    has_any_py = any(fn.endswith(".py") for fn in root_names)
    if not has_any_py and (root / "src").is_dir():
        try:
            has_any_py = any(e.name.lower().endswith(".py") for e in os.scandir(root / "src"))
        except OSError:
            pass
    if has_any_py:
        return {"cmd": "python -m py_compile", "kind": "python_compile", "source": "fallback", "confidence": "low"}

    return {"cmd": "", "kind": "none", "source": "none", "confidence": "none"}


def evaluate_recovery(
    cid: str,
    repo_root: str = "",
    error_sig: str = "",
    error_kind: str = "",
    error_excerpt: str = "",
    *,
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Track consecutive errors & recovery attempts; force hypothesis pivot at >=2 and BLOCKED at cap."""
    autonomy = ace_common.load_autonomy_config(config_path)
    max_attempts = int(autonomy["max_auto_recovery_attempts"])
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)

    eff_cid = str(cid or "default").strip()
    sess, _ = _hydrate_or_load_session(
        eff_cid,
        autonomy=autonomy,
        repo_root=repo_root,
        state_db=st_p,
        ace_db=ace_p,
        create_if_missing=True,
    )
    assert sess is not None

    prev_sig = str(sess.get("last_error_sig") or "")
    eff_sig = str(error_sig or "").strip()
    if not eff_sig:
        basis = f"{error_kind}:{error_excerpt or 'error'}"
        eff_sig = hashlib.sha256(basis.encode("utf-8", errors="replace")).hexdigest()[:16]

    consec = int(sess.get("consecutive_errors") or 0) + 1
    attempts = int(sess.get("recovery_attempts") or 0) + 1
    pivot_required = bool(consec >= 2 or (prev_sig and eff_sig == prev_sig))
    rollback_candidate = str(sess.get("last_good_checkpoint_id") or sess.get("active_checkpoint_id") or "")

    if attempts > max_attempts:
        phase = "BLOCKED"
        outcome = "escalated"
        action_taken = "escalate_blocked"
        guidance = (
            f"Auto-recovery cap reached ({attempts}/{max_attempts}, sig={eff_sig}). "
            f"Transitioned to BLOCKED; escalate cleanly with [ADMIN_BLOCKED: ...] "
            + (f"or rollback to `{rollback_candidate}`." if rollback_candidate else "for user intervention.")
        )
    else:
        phase = "RECOVER"
        outcome = "failed"
        action_taken = "pivot_required" if pivot_required else "targeted_retry"
        if pivot_required:
            rb_hint = f" or rollback via mcp_ace_admin(action='rollback', checkpoint_id='{rollback_candidate}')" if rollback_candidate else ""
            guidance = (
                f"MANDATORY HYPOTHESIS PIVOT ({attempts}/{max_attempts}, consecutive={consec}, sig={eff_sig}): "
                f"Abandon the failed approach, re-inspect root cause{rb_hint}, and verify cleanly."
            )
        else:
            guidance = (
                f"Recovery attempt {attempts}/{max_attempts} (sig={eff_sig}): "
                f"Diagnose root cause, apply targeted fix inside locked workspace, and re-run verification."
            )

    sess["phase"] = phase
    sess["consecutive_errors"] = consec
    sess["recovery_attempts"] = attempts
    sess["last_error_sig"] = eff_sig[:64]
    sess["last_error_summary"] = str(error_excerpt or error_kind or "")[:300]
    sess["last_verify_rc"] = 1
    sess["pivot_required"] = 1 if pivot_required else 0
    if repo_root and os.path.isdir(repo_root):
        rid, canon = ace_common.ace_repo_id(repo_root)
        sess["repo_id"] = rid
        sess["repo_root"] = canon
    _save_session_dual(sess, state_db=st_p, ace_db=ace_p)

    now = int(time.time())
    rec_row = (
        eff_cid,
        str(sess.get("repo_id") or ""),
        attempts,
        eff_sig[:64],
        str(error_kind or "error")[:64],
        str(error_excerpt or "")[:400],
        action_taken,
        rollback_candidate,
        outcome,
        now,
    )

    def _insert_rec(db_p: Path, *, full: bool) -> None:
        con = _open_admin_db(db_p, ensure_ace_full=full)
        try:
            def _tx() -> None:
                con.execute(
                    """
                    INSERT INTO admin_recovery_log(
                        cid, repo_id, attempt_no, error_sig, error_kind, error_excerpt,
                        action_taken, checkpoint_id, outcome, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rec_row,
                )
            ace_common.sqlite_write_immediate(con, db_p, _tx)
        finally:
            con.close()

    _insert_rec(ace_p, full=True)
    try:
        _insert_rec(st_p, full=False)
    except Exception:
        pass

    return {
        "ok": True,
        "phase": phase,
        "attempt_no": attempts,
        "max_attempts": max_attempts,
        "pivot_required": pivot_required,
        "rollback_candidate": rollback_candidate,
        "guidance": guidance,
    }


# ---------------------------------------------------------------------------
# SEC-11A..11E Fail-Closed Boundary Validator
# ---------------------------------------------------------------------------

_SAFE_CID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _resolve_effective_artifact_dir(artifact_dir: str, cid: str) -> str:
    """Resolve active conversation's own artifact/browser_sandbox dir (never .gemini/config or other cids)."""
    if artifact_dir and artifact_dir.strip():
        return artifact_dir.strip()
    c = str(cid or "").strip()
    if not c or not _SAFE_CID_RE.match(c):
        return ""
    up = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    if not up:
        return ""
    brain_cid = os.path.abspath(os.path.join(up, ".gemini", "antigravity", "brain", c))
    if _has_reparse_in_chain(brain_cid):
        return ""
    return brain_cid


def _is_safe_artifact_path(candidate_abs: str, artifact_dir: str) -> bool:
    if not artifact_dir or not candidate_abs:
        return False
    try:
        if _has_reparse_in_chain(artifact_dir) or _has_reparse_in_chain(candidate_abs):
            return False
        art_real = os.path.realpath(os.path.abspath(artifact_dir))
        cand_real = os.path.realpath(candidate_abs) if os.path.lexists(candidate_abs) else os.path.abspath(candidate_abs)
        if not _is_subpath_or_eq(ace_common.norm_path_key(cand_real), ace_common.norm_path_key(art_real)):
            return False
        ext = Path(cand_real).suffix.lower()
        return ext in _SAFE_ARTIFACT_EXTS and ext not in _EXEC_ARTIFACT_EXTS
    except OSError:
        return False


def _is_safe_temp_scratch_path(real_target: str) -> bool:
    """Allow run_command scratch paths inside system %TEMP% (never %TEMP%\\agy_quota_guard)."""
    if not real_target:
        return False
    try:
        tdir = os.path.realpath(os.path.abspath(tempfile.gettempdir()))
    except OSError:
        return False
    if not tdir:
        return False
    tk = ace_common.norm_path_key(real_target)
    base_k = ace_common.norm_path_key(tdir).rstrip("\\/")
    qg_k = base_k + "\\agy_quota_guard"
    if tk == qg_k or tk.startswith(qg_k + "\\"):
        return False
    return tk == base_k or tk.startswith(base_k + "\\")


def _expand_temp_env_prefix(raw_path: str) -> str:
    s = str(raw_path or "")
    low = s.lower()
    for pfx, env_k in (
        ("$env:temp", "TEMP"),
        ("$env:tmp", "TMP"),
        ("%temp%", "TEMP"),
        ("%tmp%", "TMP"),
    ):
        if low.startswith(pfx) and (len(s) == len(pfx) or s[len(pfx)] in ("\\", "/")):
            val = os.environ.get(env_k) or tempfile.gettempdir()
            if val:
                return val.rstrip("\\/") + s[len(pfx):]
    return s


def _validate_target_path_sec11(
    raw_path: str,
    effective_roots: list[str],
    protected_paths: list[str],
    *,
    base_cwd: str = "",
    artifact_dir: str = "",
    allow_temp_scratch: bool = False,
    allow_in_root_dotdot: bool = False,
) -> tuple[str, str, str]:
    """Validate a single file target path. Returns ('ok'|'deny', rule_id, reason)."""
    if not isinstance(raw_path, str) or not raw_path or not raw_path.strip():
        return "deny", "SEC-11B", "SEC-11B: empty target path"
    s = _expand_temp_env_prefix(raw_path) if allow_temp_scratch else raw_path  # P1-3a: validate RAW path BEFORE stripping so trailing space/dot is caught!

    # 1. SEC-11C protected host paths FIRST (expanding ~ / %ENV% strictly for protected detection)
    prot_hit = _matches_protected_path(s, protected_paths, base_cwd=base_cwd)
    if prot_hit:
        return "deny", "SEC-11C", f"SEC-11C: target hits protected host path ({prot_hit}): {s}"

    # 2. SEC-11B syntax safety (rejects .., ~/, \\?\, UNC, ADS, control chars, trailing space/dot, reserved Win32 names)
    ok_syn, syn_reason = ace_common.validate_safe_rel_or_abs_path(s, allow_abs=True, reject_tilde=True)
    if not ok_syn:
        if not (
            allow_in_root_dotdot
            and syn_reason == "path_traversal"
            and not s.startswith(("\\\\", "//", "~"))
            and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s)
        ):
            return "deny", "SEC-11B", f"SEC-11B: unsafe path syntax ({syn_reason}): {s}"

    if not effective_roots:
        return "deny", "SEC-11B", "SEC-11B: authorized_roots is empty; lock at least one workspace root first."

    # 3. Resolve relative path deterministically
    if os.path.isabs(s):
        cand_abs = os.path.abspath(s)
    elif base_cwd:
        cand_abs = os.path.abspath(os.path.join(base_cwd, s))
    elif len(effective_roots) == 1:
        cand_abs = os.path.abspath(os.path.join(effective_roots[0], s))
    else:
        return "deny", "SEC-11B", f"SEC-11B: ambiguous relative path without cwd across multiple roots: {s}"

    # 4. Reject reparse points / symlinks / NTFS junctions on target & ancestors
    if _has_reparse_in_chain(cand_abs):
        return "deny", "SEC-11B", f"SEC-11B: symlink/junction/reparse point blocked: {s}"

    real_target = os.path.realpath(cand_abs) if os.path.lexists(cand_abs) else cand_abs

    # Re-check SEC-11C after realpath resolution
    prot_real = _matches_protected_path(real_target, protected_paths)
    if prot_real:
        return "deny", "SEC-11C", f"SEC-11C: resolved path hits protected host path ({prot_real}): {s}"

    # 5. Safe non-exec artifact exception
    if _is_safe_artifact_path(real_target, artifact_dir):
        return "ok", "", ""

    # 5b. Safe temporary scratch directory inside %TEMP% for run_command scripts (never agy_quota_guard)
    if allow_temp_scratch and _is_safe_temp_scratch_path(real_target):
        return "ok", "", ""

    # 6. Strict workspace root containment
    if not _is_under_any_root(real_target, effective_roots):
        return "deny", "SEC-11B", f"SEC-11B: path lies outside authorized_roots: {s}"

    return "ok", "", ""


def _has_fresh_checkpoint(
    repo_hint: str,
    cid: str,
    effective_roots: list[str],
    *,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> bool:
    """Require BOTH target repo_root containment match AND (row.cid == cid OR row.cid == '') AND age <= 120s."""
    cutoff = int(time.time()) - _FRESH_CHECKPOINT_MAX_AGE_SEC
    hint_k = ""
    if repo_hint:
        try:
            resolved_hint = (
                os.path.realpath(os.path.abspath(repo_hint))
                if os.path.isabs(repo_hint)
                else (
                    os.path.realpath(os.path.abspath(os.path.join(effective_roots[0], repo_hint)))
                    if effective_roots
                    else os.path.abspath(repo_hint)
                )
            )
            hint_k = ace_common.norm_path_key(resolved_hint)
        except OSError:
            hint_k = ace_common.norm_path_key(repo_hint)
    root_keys = [ace_common.norm_path_key(r) for r in effective_roots]

    for db_p in (_resolve_state_db_path(state_db), _resolve_ace_db_path(ace_db)):
        if not db_p.is_file():
            continue
        con = _open_admin_db(db_p, ensure_ace_full=False)
        try:
            rows = con.execute(
                "SELECT checkpoint_id, cid, repo_root, created_at FROM admin_checkpoints "
                "WHERE status IN ('clean', 'active') AND created_at >= ? "
                "ORDER BY created_at DESC LIMIT 30",
                (cutoff,),
            ).fetchall()
        except sqlite3.OperationalError:
            rows = []
        finally:
            con.close()
        for _chk_id, r_cid, r_root, _ts in rows:
            row_cid = str(r_cid or "").strip()
            # P0-5: Strict session isolation (allow exact cid match or unscoped CLI checkpoint row_cid=='')
            if cid and row_cid and row_cid != cid:
                continue
            raw_rr = str(r_root or "").strip()
            if not raw_rr:
                continue
            try:
                rk = ace_common.norm_path_key(os.path.realpath(os.path.abspath(raw_rr)))
            except OSError:
                rk = ace_common.norm_path_key(raw_rr)
            if hint_k:
                if _is_subpath_or_eq(hint_k, rk) or _is_subpath_or_eq(rk, hint_k):
                    return True
                continue
            if root_keys and any(_is_subpath_or_eq(rk, ak) or _is_subpath_or_eq(ak, rk) for ak in root_keys):
                return True
    return False


def _split_shell_segments(cmd: str) -> list[str]:
    """Quote-aware shell command splitter on unquoted ;, |, &&, ||, and newlines (parity with C++20)."""
    segs: list[str] = []
    buf: list[str] = []
    in_q = ""
    n = len(cmd)
    i = 0
    while i < n:
        ch = cmd[i]
        if in_q:
            if ch in ("\\", "`") and i + 1 < n and cmd[i + 1] == in_q:
                buf.append(ch)
                buf.append(cmd[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == in_q:
                in_q = ""
            i += 1
            continue
        if ch in ('"', "'"):
            in_q = ch
            buf.append(ch)
            i += 1
            continue
        if ch in (";", "\n", "\r"):
            seg = "".join(buf).strip()
            if seg:
                segs.append(seg)
            buf.clear()
            i += 1
            continue
        if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
            seg = "".join(buf).strip()
            if seg:
                segs.append(seg)
            buf.clear()
            i += 2
            continue
        if ch == "|":
            seg = "".join(buf).strip()
            if seg:
                segs.append(seg)
            buf.clear()
            i += 2 if (i + 1 < n and cmd[i + 1] == "|") else 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segs.append(tail)
    return segs


def _extract_shell_candidate_paths(cmd: str) -> list[str]:
    """Extract explicit and embedded path tokens from a shell command (preserving quoted spaces/parens)."""
    cands: list[str] = []
    seen: set[str] = set()

    def _add(tok: str, *, preserve_trailing: bool = False) -> None:
        raw_t = str(tok or "")
        t = raw_t.lstrip() if preserve_trailing else raw_t.strip()
        if not preserve_trailing:
            t = t.strip("\"'")
        if t and t.strip() and t not in seen:
            seen.add(t)
            cands.append(t)

    def _looks_like_path(t: str) -> bool:
        if not t or "\n" in t or "\r" in t:
            return False
        low = t.lower()
        # Ignore URL schemes, PowerShell :: static calls, bare // comments, and non-path git ranges (a..b)
        if low.startswith(("http://", "https://", "file://", "ws://", "wss://", "git://", "mailto:")):
            return False
        if "::" in t and not _WIN_DRIVE_PATH_RE.match(t):
            return False
        if t.startswith("//"):
            # Only treat //?/, //./, or //host/share as UNC/device; ignore JS/Java/C++ // comments
            if len(t) >= 4 and t[2] in ("?", ".") and t[3] == "/":
                return True
            rest = t[2:]
            slash = rest.find("/")
            return bool(slash > 0 and slash + 1 < len(rest) and re.match(r"^[A-Za-z0-9._-]+$", rest[:slash]))
        if low.startswith("$env:"):
            var_part = low[5:].split("\\", 1)[0].split("/", 1)[0]
            return var_part in (
                "temp", "tmp", "userprofile", "home", "windir", "systemroot",
                "appdata", "localappdata", "programfiles", "programdata", "gemini_home",
            )
        if t.startswith("$") and ":" in t and "\\" not in t and "/" not in t:
            return False
        if (
            _WIN_DRIVE_PATH_RE.match(t)
            or ace_common.has_tilde_prefix(t)
            or t.startswith("\\\\")
            or t == ".."
            or "..\\" in t
            or "../" in t
            or t.endswith(("\\..", "/.."))
            or _ENV_PATH_TOKEN_RE.search(t)
            or "\\" in t
            or "/" in t
            or (
                ":" in t
                and "::" not in t
                and not t.startswith("[")
                and (low.endswith(":$data") or "." in t.split(":", 1)[0])
            )
        ):
            return True
        return False

    def _is_single_quoted_path(inner: str) -> bool:
        s = inner.lstrip()
        if not s:
            return False
        # Must begin like a path and contain no shell control operators or nested quotes
        if any(ch in s for ch in ("'", '"', ";", "|", "\n", "\r", ">", "<")) or "&&" in s or "||" in s:
            return False
        return bool(
            re.match(r"^[A-Za-z]:[\\/]", s)
            or s.startswith(("\\\\", "//", "~/", "~\\", "..\\", "../", "%", "$env:", "$HOME"))
        )

    def _scan_embedded(text: str, depth: int = 0) -> str:
        if not text or depth > 3:
            return ""
        for m in _REDIR_TARGET_RE.finditer(text):
            grp = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else (m.group(3) or ""))
            _add(grp, preserve_trailing=(m.group(1) is not None or m.group(2) is not None))

        # Single-pass top-level quote extraction: process quoted spans FIRST and mask them
        # out so unquoted regexes & tokenizers never split quoted paths containing spaces/parens!
        unquoted_parts: list[str] = []
        n = len(text)
        i = 0
        while i < n:
            ch = text[i]
            if ch in ('"', "'"):
                q = ch
                j = i + 1
                while j < n and text[j] != q:
                    j += 1
                if j < n:
                    inner = text[i + 1 : j]
                    if inner.strip():
                        if _is_single_quoted_path(inner):
                            _add(inner, preserve_trailing=True)
                        else:
                            _scan_embedded(inner, depth + 1)
                    unquoted_parts.append(" ")
                    i = j + 1
                    continue
            unquoted_parts.append(ch)
            i += 1

        unquoted = "".join(unquoted_parts)
        for m in _WIN_DRIVE_PATH_RE.finditer(unquoted):
            _add(m.group(1))
        for m in _TILDE_TOKEN_RE.finditer(unquoted):
            _add(m.group(1))
        for m in _ENV_PATH_TOKEN_RE.finditer(unquoted):
            _add(m.group(0))
        for m in _REL_TRAVERSAL_RE.finditer(unquoted):
            _add(m.group(1))
        return unquoted

    for seg in _split_shell_segments(cmd):
        s = seg.strip()
        if not s:
            continue
        # Strip pos-0 executable token cleanly (handling quoted pos-0 like "C:\Program Files\Python\python.exe")
        if s.startswith(("[", "(", "{")):
            arg_tail = s
        elif s[0] in ('"', "'"):
            q0 = s[0]
            end_q = s.find(q0, 1)
            arg_tail = s[end_q + 1:] if end_q > 0 else ""
        else:
            m_ws = re.search(r"\s", s)
            arg_tail = s[m_ws.start():] if m_ws else ""

        unquoted_tail = _scan_embedded(arg_tail, depth=0)

        # Scan remaining unquoted tokens for -Flag:value / -Flag=value and relative/ADS paths
        for raw_tok in unquoted_tail.split():
            rt = raw_tok.strip()
            if not rt:
                continue
            fm = _FLAG_PREFIX_RE.match(rt)
            if fm:
                rhs = fm.group(1).strip().strip("\"'")
                if _looks_like_path(rhs):
                    _add(rhs)
                continue
            if rt.startswith(("-", "/")):
                continue
            t = rt.strip("\"'")
            if _looks_like_path(t):
                _add(t)

    return cands


def _check_shell_command_sec11(
    cmd: str,
    effective_roots: list[str],
    autonomy: dict[str, Any],
    *,
    base_cwd: str = "",
    cid: str = "",
    artifact_dir: str = "",
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> tuple[str, str, str]:
    """Validate a shell command against SEC-11A, SEC-11C, SEC-11D, SEC-11B."""
    raw = str(cmd or "").strip()
    if not raw:
        return "ok", "", ""

    de_esc = re.sub(r"[`^]", "", raw)
    # P0-6: Replace quotes with SPACE (preserving token boundaries like $p.Verb="runas" -> .Verb= runas )
    # while also keeping compact form to defeat split-token obfuscation like r"u"nas!
    de_quote_sp = re.sub(r"['\"]", " ", de_esc)
    de_quote_tight = re.sub(r"['\"]", "", de_esc)

    # 1. SEC-11A: Non-overridable OS elevation block
    for tag, rx in _SEC11A_PATTERNS:
        if rx.search(de_esc) or rx.search(de_quote_sp) or rx.search(de_quote_tight):
            return "deny", "SEC-11A", f"SEC-11A: OS elevation/UAC command denied ({tag}, forbid_os_elevation=true)."

    cand_paths = _extract_shell_candidate_paths(de_esc)

    # SEC-11A: icacls with /grant, /setowner, system paths, or outside workspace
    if _ICACLS_CMD_RE.search(de_esc) or _ICACLS_CMD_RE.search(de_quote_sp):
        if _ICACLS_GRANT_OR_SYS_RE.search(de_quote_sp):
            return "deny", "SEC-11A", "SEC-11A: icacls privilege/ACL modification denied (forbid_os_elevation=true)."
        for cp in cand_paths:
            st_ic, _r_ic, _m_ic = _validate_target_path_sec11(
                cp, effective_roots, autonomy["protected_paths"], base_cwd=base_cwd, artifact_dir=""
            )
            if st_ic != "ok":
                return "deny", "SEC-11A", f"SEC-11A: icacls targeting outside/protected path denied: {cp}"

    # 2. SEC-11C: Host network / DNS / service / proxy tampering
    for tag, rx in _SEC11C_HOST_TAMPER_PATTERNS:
        if rx.search(de_esc) or rx.search(de_quote_sp) or rx.search(de_quote_tight):
            return "deny", "SEC-11C", f"SEC-11C: host network/service/proxy tampering denied ({tag})."

    is_mut = bool(_MUTATING_SHELL_RE.search(de_esc) or _MUTATING_SHELL_RE.search(de_quote_sp))
    is_inline_script = bool(_INLINE_SCRIPT_CMD_RE.search(de_esc) or _INLINE_SCRIPT_CMD_RE.search(de_quote_sp))

    # 3. SEC-11C: Credential vault & immutable protected host paths
    for cp in cand_paths:
        exp = _expand_path_for_protected_check(cp).replace("/", "\\").lower()
        for vault in _CRED_VAULT_DIRS:
            if f"\\{vault}\\" in exp or exp.endswith(f"\\{vault}") or f"/{vault}/" in cp.lower():
                return "deny", "SEC-11C", f"SEC-11C: access to protected credential vault ({vault}) denied: {cp}"
        prot_hit = _matches_protected_path(cp, autonomy["protected_paths"], base_cwd=base_cwd)
        if prot_hit:
            if is_mut or is_inline_script or any(
                exp.endswith("\\" + fn.lower()) for fn in (*_PROTECTED_GEMINI_FILES, "hosts")
            ):
                return "deny", "SEC-11C", f"SEC-11C: command targets immutable protected host path ({prot_hit}): {cp}"

    # 4. SEC-11B: Obfuscated PowerShell -> fail-closed force_ask
    if _SEC11B_OBFUSCATED_PS_RE.search(de_esc) or _SEC11B_OBFUSCATED_PS_RE.search(de_quote_sp):
        return "force_ask", "SEC-11B", "SEC-11B: obfuscated/dynamic PowerShell execution requires explicit user confirmation."

    # 5. SEC-11D: Git boundary & pre-destructive checkpoint gate
    for seg in _split_shell_segments(de_esc):
        s = seg.strip()
        if not s:
            continue
        try:
            toks = shlex.split(s, posix=False)
        except ValueError:
            toks = s.split()
        if not toks:
            continue
        exe_base = os.path.basename(toks[0].strip("\"'")).lower()
        if exe_base not in ("git", "git.exe"):
            continue

        # Parse git global options (-C, --git-dir, --work-tree) validating ALL paths via SEC-11B/C!
        git_cwd = base_cwd
        subcmd = ""
        sub_args: list[str] = []
        i = 1
        while i < len(toks):
            tk = toks[i].strip("\"'")
            if tk == "-C" and i + 1 < len(toks):
                dir_val = toks[i + 1].strip("\"'")
                status_c, rule_c, rsn_c = _validate_target_path_sec11(
                    dir_val, effective_roots, autonomy["protected_paths"],
                    base_cwd=git_cwd, artifact_dir="",
                )
                if status_c != "ok":
                    return status_c, rule_c, rsn_c
                git_cwd = os.path.abspath(dir_val if os.path.isabs(dir_val) else os.path.join(git_cwd or (effective_roots[0] if effective_roots else ""), dir_val))
                i += 2
                continue
            if tk.startswith("-C") and len(tk) > 2:
                dir_val = tk[2:].strip("\"'")
                status_c, rule_c, rsn_c = _validate_target_path_sec11(
                    dir_val, effective_roots, autonomy["protected_paths"],
                    base_cwd=git_cwd, artifact_dir="",
                )
                if status_c != "ok":
                    return status_c, rule_c, rsn_c
                git_cwd = os.path.abspath(dir_val if os.path.isabs(dir_val) else os.path.join(git_cwd or (effective_roots[0] if effective_roots else ""), dir_val))
                i += 1
                continue
            if tk in ("--git-dir", "--work-tree") and i + 1 < len(toks):
                dir_val = toks[i + 1].strip("\"'")
                status_g, rule_g, rsn_g = _validate_target_path_sec11(
                    dir_val, effective_roots, autonomy["protected_paths"],
                    base_cwd=git_cwd, artifact_dir="",
                )
                if status_g != "ok":
                    return status_g, rule_g, rsn_g
                if tk == "--work-tree":
                    git_cwd = os.path.abspath(dir_val if os.path.isabs(dir_val) else os.path.join(git_cwd or (effective_roots[0] if effective_roots else ""), dir_val))
                i += 2
                continue
            if tk.startswith(("--git-dir=", "--work-tree=")):
                opt_k, dir_val = tk.split("=", 1)
                dir_val = dir_val.strip("\"'")
                status_g, rule_g, rsn_g = _validate_target_path_sec11(
                    dir_val, effective_roots, autonomy["protected_paths"],
                    base_cwd=git_cwd, artifact_dir="",
                )
                if status_g != "ok":
                    return status_g, rule_g, rsn_g
                if opt_k == "--work-tree":
                    git_cwd = os.path.abspath(dir_val if os.path.isabs(dir_val) else os.path.join(git_cwd or (effective_roots[0] if effective_roots else ""), dir_val))
                i += 1
                continue
            if tk == "-c" and i + 1 < len(toks):
                i += 2
                continue
            if tk.startswith("-"):
                i += 1
                continue
            subcmd = tk.lower()
            sub_args = [a.strip("\"'") for a in toks[i + 1:]]
            break

        if subcmd == "push":
            if autonomy["require_consent_for_external_push"]:
                return (
                    "force_ask",
                    "SEC-11D",
                    "SEC-11D: external `git push` requires explicit user confirmation (require_consent_for_external_push=true).",
                )
        else:
            destructive_git = ""
            if subcmd == "reset" and any(a == "--hard" for a in sub_args):
                destructive_git = "git reset --hard"
            elif subcmd == "clean" and any(
                a == "--force" or (a.startswith("-") and not a.startswith("--") and "f" in a[1:])
                for a in sub_args
            ):
                destructive_git = "git clean -f"
            elif subcmd == "branch" and (
                any(a == "-D" or (a.startswith("-") and not a.startswith("--") and "D" in a[1:]) for a in sub_args)
                or ("--delete" in sub_args and "--force" in sub_args)
            ):
                destructive_git = "git branch -D"
            elif subcmd == "checkout" and (
                any(a in ("-f", "--force") for a in sub_args)
                or "." in sub_args
            ):
                destructive_git = "git checkout -- ."
            elif subcmd == "restore" and "." in sub_args and not (
                ("--staged" in sub_args or "-S" in sub_args)
                and not ("--worktree" in sub_args or "-W" in sub_args)
            ):
                destructive_git = "git restore ."

            if destructive_git:
                if autonomy["auto_checkpoint_enabled"] and not _has_fresh_checkpoint(
                    git_cwd, cid, effective_roots, state_db=state_db, ace_db=ace_db
                ):
                    return (
                        "deny",
                        "SEC-11D",
                        f"SEC-11D: `{destructive_git}` requires a fresh checkpoint (<= 120s) for this repo/session. "
                        "Call mcp_ace_admin(action='checkpoint', label='pre_destructive') first.",
                    )
            elif subcmd in _LOCAL_GIT_SAFE_SUBCMDS and not autonomy["allow_local_git"]:
                return "force_ask", "SEC-11D", f"SEC-11D: local git `{subcmd}` requires confirmation (allow_local_git=false)."

    # 6. SEC-11B: Containment checks on cwd, unsafe path syntax, and mutating/inline-script path args
    if not effective_roots:
        return "deny", "SEC-11B", "SEC-11B: authorized_roots is empty; lock at least one workspace root first."

    if base_cwd:
        st_cwd, r_cwd, m_cwd = _validate_target_path_sec11(
            base_cwd, effective_roots, autonomy["protected_paths"], artifact_dir=""
        )
        if st_cwd != "ok":
            return st_cwd, r_cwd, m_cwd

    # Always reject Win32 extended/device prefixes and UNC paths in shell commands
    if re.search(r"(?:\\\\[?.]\\|//[?.]/)", de_esc):
        return "deny", "SEC-11B", "SEC-11B: Win32 device/extended path prefix blocked in shell command."
    if re.search(r"(?:^|[\s\"'=<>])\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+", de_esc):
        return "deny", "SEC-11B", "SEC-11B: UNC network path blocked in shell command."

    if is_mut or is_inline_script:
        for cp in cand_paths:
            cp_low = cp.lstrip().lower()
            is_explicit_temp = any(
                cp_low.startswith(p) and (len(cp_low) == len(p) or cp_low[len(p)] in ("\\", "/"))
                for p in ("$env:temp", "$env:tmp", "%temp%", "%tmp%")
            )
            st_p, r_p, m_p = _validate_target_path_sec11(
                cp, effective_roots, autonomy["protected_paths"],
                base_cwd=base_cwd, artifact_dir=artifact_dir,
                allow_temp_scratch=is_explicit_temp, allow_in_root_dotdot=True,
            )
            if st_p != "ok":
                return st_p, r_p, m_p

    return "ok", "", ""


def validate_admin_boundary(
    tool_name: str,
    tool_args: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    cid: str = "",
    workspace_paths: list[str] | None = None,
    artifact_dir: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Fail-closed SEC-11A..11E boundary validator (exact parity with native C++20 PreToolUse)."""
    autonomy = _extract_autonomy(cfg)
    autonomy["forbid_os_elevation"] = True  # Hard non-overridable invariant

    tname = str(tool_name or "").strip()
    args = tool_args if isinstance(tool_args, dict) else {}

    # Unwrap lazy-routed call_mcp_tool(ServerName="ace", ToolName="admin"|"admin_ui_action")
    if tname == "call_mcp_tool":
        srv = str(args.get("ServerName") or args.get("server_name") or "").strip().lower()
        sub_t = str(args.get("ToolName") or args.get("tool_name") or "").strip().lower()
        if srv == "ace" and sub_t in ("admin", "admin_ui_action"):
            tname = "mcp_ace_" + sub_t
            sub_a = args.get("Arguments") if isinstance(args.get("Arguments"), dict) else args.get("arguments")
            args = sub_a if isinstance(sub_a, dict) else {}

    def _finish(decision: str, rule_id: str, reason: str = "", *, auto_approved: bool = False) -> dict[str, Any]:
        if cid and autonomy["mode"] == "admin":
            if decision == "deny":
                _bump_session_counter(cid, "blocked_ops_count", autonomy=autonomy, state_db=state_db, ace_db=ace_db)
            elif auto_approved or decision == "auto_approve":
                _bump_session_counter(cid, "auto_approved_count", autonomy=autonomy, state_db=state_db, ace_db=ace_db)
        out: dict[str, Any] = {"decision": "allow" if decision == "auto_approve" else decision, "rule_id": rule_id}
        if auto_approved or decision == "auto_approve":
            out["auto_approved"] = True
        if reason:
            out["reason"] = reason
        return out

    # P0-2c: SEC-11E MUST ALWAYS be enforced BEFORE any mode != "admin" early return!
    if tname in ("mcp_ace_admin_ui_action", "admin_ui_action"):
        return _finish(
            "deny",
            "SEC-11E",
            "SEC-11E: app-only UI action cannot be invoked by model; use the Admin Mode UI panel directly.",
        )

    if tname in ("mcp_ace_admin", "admin"):
        act = str(args.get("action") or "status").strip().lower()
        target_mode = str(args.get("mode") or "").strip().lower()
        if act in ("set_mode", "mode") and (target_mode == "admin" or bool(args.get("authorized_roots"))):
            return _finish(
                "force_ask",
                "SEC-11E",
                "SEC-11E: Model-initiated Admin Mode activation or root widening requires explicit user confirmation.",
            )
        if act == "set_scope":
            return _finish(
                "force_ask",
                "SEC-11E",
                "SEC-11E: Model-initiated workspace scope changes require explicit user confirmation.",
            )
        return _finish("allow", "")

    if autonomy["mode"] != "admin":
        return {"decision": "allow", "rule_id": ""}

    # Read-only / non-mutating tools pass untouched
    if tname not in ("edit_file", "replace_file_content", "multi_replace_file_content", "write_file", "run_command", "mcp_ace_exec", "exec", "mcp_ace_vm", "vm"):
        return _finish("allow", "")

    # Build validated effective roots
    effective_roots: list[str] = []
    for raw_r in autonomy["authorized_roots"]:
        ok_r, real_r, _ = _validate_authorized_root(raw_r)
        if ok_r:
            effective_roots.append(real_r)

    # Auto-inherit validated active Antigravity workspacePaths whenever strict_root_lock is False (default) or authorized_roots is empty
    # (still strictly rejects drive roots, system dirs, home, .gemini, %TEMP%, and reparse points!)
    if (not autonomy.get("strict_root_lock", False) or not effective_roots) and workspace_paths:
        for wp in workspace_paths:
            ok_w, real_w, _ = _validate_authorized_root(str(wp or ""))
            if ok_w and real_w not in effective_roots:
                effective_roots.append(real_w)

    # Swarm worker / child worktree union (§3.3 & §4.5B) strictly for validated branch worktrees
    if workspace_paths and effective_roots and cid:
        sess = _read_session_from_db(_resolve_state_db_path(state_db), cid) or _read_session_from_db(
            _resolve_ace_db_path(ace_db), cid
        )
        is_child_worker = bool(sess and sess.get("root_cid") and sess.get("root_cid") != cid)
        for wp in workspace_paths:
            wp_s = str(wp or "").strip()
            if not wp_s or not os.path.isdir(wp_s):
                continue
            if _has_reparse_in_chain(wp_s) or _matches_protected_path(wp_s, autonomy["protected_paths"]):
                continue
            wp_real = os.path.realpath(os.path.abspath(wp_s))
            if is_child_worker or _is_under_any_root(wp_real, effective_roots):
                if wp_real not in effective_roots:
                    effective_roots.append(wp_real)

    # Active conversation's own artifact & browser_sandbox directory (never .gemini/config or other cids)
    eff_artifact_dir = _resolve_effective_artifact_dir(artifact_dir, cid)

    # Direct file edit/write tools (P1-3a: pass RAW target without .strip()!)
    if tname in ("edit_file", "replace_file_content", "multi_replace_file_content", "write_file"):
        raw_t = args.get("Path") if args.get("Path") is not None else (
            args.get("path") if args.get("path") is not None else args.get("TargetFile")
        )
        target = raw_t if isinstance(raw_t, str) else ""
        st, rid, rsn = _validate_target_path_sec11(
            target, effective_roots, autonomy["protected_paths"], artifact_dir=eff_artifact_dir
        )
        if st != "ok":
            return _finish(st, rid, rsn)
        return _finish("auto_approve", "SEC-11-OK")

    # Shell execution tool
    if tname == "run_command":
        cmd = str(args.get("CommandLine") or args.get("command") or args.get("cmd") or "")
        raw_cwd = args.get("Cwd") if args.get("Cwd") is not None else args.get("cwd")
        cwd = raw_cwd if isinstance(raw_cwd, str) else ""
        st, rid, rsn = _check_shell_command_sec11(
            cmd,
            effective_roots,
            autonomy,
            base_cwd=cwd,
            cid=cid,
            artifact_dir=eff_artifact_dir,
            state_db=state_db,
            ace_db=ace_db,
        )
        if st != "ok":
            return _finish(st, rid, rsn)
        return _finish("auto_approve", "SEC-11-OK")

    # mcp_ace_exec / exec (run / patch_verify / diagnose) — P0-7: prefer cwd || root || repo_root
    if tname in ("mcp_ace_exec", "exec"):
        raw_base = (
            args.get("cwd") if args.get("cwd") else (
                args.get("root") if args.get("root") else args.get("repo_root")
            )
        )
        root_arg = raw_base if isinstance(raw_base, str) else ""
        if root_arg:
            st_r, rid_r, rsn_r = _validate_target_path_sec11(
                root_arg, effective_roots, autonomy["protected_paths"], artifact_dir=""
            )
            if st_r != "ok":
                return _finish(st_r, rid_r, rsn_r)
        edits = args.get("edits")
        if isinstance(edits, list):
            for ed in edits:
                if isinstance(ed, dict):
                    raw_ep = (
                        ed.get("path") if ed.get("path") is not None else (
                            ed.get("file") if ed.get("file") is not None else (
                                ed.get("target") if ed.get("target") is not None else ed.get("rel_path")
                            )
                        )
                    )
                    ep = raw_ep if isinstance(raw_ep, str) else ""
                    if ep:
                        st_e, rid_e, rsn_e = _validate_target_path_sec11(
                            ep, effective_roots, autonomy["protected_paths"],
                            base_cwd=root_arg, artifact_dir=eff_artifact_dir,
                        )
                        if st_e != "ok":
                            return _finish(st_e, rid_e, rsn_e)
        cmd = str(args.get("cmd") or args.get("verify_cmd") or args.get("command") or "")
        if cmd:
            st_c, rid_c, rsn_c = _check_shell_command_sec11(
                cmd,
                effective_roots,
                autonomy,
                base_cwd=root_arg,
                cid=cid,
                artifact_dir=eff_artifact_dir,
                state_db=state_db,
                ace_db=ace_db,
            )
            if st_c != "ok":
                return _finish(st_c, rid_c, rsn_c)
        if not effective_roots:
            return _finish("deny", "SEC-11B", "SEC-11B: authorized_roots is empty; lock at least one workspace root first.")
        return _finish("auto_approve", "SEC-11-OK")

    # mcp_ace_vm / vm (P0-4: inspect mode AND action, resolve path/root/repo_root/cwd!)
    if tname in ("mcp_ace_vm", "vm"):
        vm_mode = str(args.get("mode") or "").strip().lower()
        vm_act = str(args.get("action") or "").strip().lower()
        raw_root = (
            args.get("path") if args.get("path") else (
                args.get("root") if args.get("root") else (
                    args.get("repo_root") if args.get("repo_root") else args.get("cwd")
                )
            )
        )
        root_arg = raw_root if isinstance(raw_root, str) else ""
        edits = args.get("edits")
        is_patch = (vm_mode == "patch") or (vm_act == "patch") or bool(edits)
        if root_arg:
            st_r, rid_r, rsn_r = _validate_target_path_sec11(
                root_arg, effective_roots, autonomy["protected_paths"], artifact_dir=""
            )
            if st_r != "ok":
                return _finish(st_r, rid_r, rsn_r)
        if isinstance(edits, list):
            for ed in edits:
                if isinstance(ed, dict):
                    raw_ep = (
                        ed.get("path") if ed.get("path") is not None else (
                            ed.get("file") if ed.get("file") is not None else (
                                ed.get("target") if ed.get("target") is not None else ed.get("rel_path")
                            )
                        )
                    )
                    ep = raw_ep if isinstance(raw_ep, str) else ""
                    if ep:
                        st_e, rid_e, rsn_e = _validate_target_path_sec11(
                            ep, effective_roots, autonomy["protected_paths"],
                            base_cwd=root_arg, artifact_dir=eff_artifact_dir,
                        )
                        if st_e != "ok":
                            return _finish(st_e, rid_e, rsn_e)
        vm_cmd = str(args.get("verify_cmd") or args.get("cmd") or "")
        if vm_cmd:
            st_c, rid_c, rsn_c = _check_shell_command_sec11(
                vm_cmd, effective_roots, autonomy, base_cwd=root_arg, cid=cid,
                artifact_dir=eff_artifact_dir, state_db=state_db, ace_db=ace_db,
            )
            if st_c != "ok":
                return _finish(st_c, rid_c, rsn_c)
        if is_patch:
            if not effective_roots:
                return _finish("deny", "SEC-11B", "SEC-11B: authorized_roots is empty; lock at least one workspace root first.")
            return _finish("auto_approve", "SEC-11-OK")
        return _finish("allow", "")

    return _finish("allow", "")


# ---------------------------------------------------------------------------
# PreInvocation & Stop Hook Evaluators (§4.5A & §4.5D)
# ---------------------------------------------------------------------------

def format_pre_invocation_context(
    cid: str,
    payload: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Build delta-only <= 600 B Admin Mode PreInvocation context with %TEMP%-wipe auto-hydration."""
    noop = {"inject": False, "text": "", "hash": "", "phase": "", "hydrated": False}
    autonomy = _extract_autonomy(cfg)
    if autonomy["mode"] != "admin":
        return noop

    pl = payload if isinstance(payload, dict) else {}
    eff_cid = str(cid or pl.get("conversationId") or pl.get("conversation_id") or "").strip()
    root_cid = str(pl.get("rootConversationId") or pl.get("root_conversation_id") or "").strip()
    if not eff_cid:
        return noop
    if (
        pl.get("is_swarm_worker")
        or pl.get("isSwarmWorker")
        or pl.get("caller_is_ro")
        or pl.get("callerIsRo")
        or pl.get("is_subagent")
        or pl.get("isSubagent")
        or (root_cid and root_cid != eff_cid)
    ):
        return noop

    ws_paths = pl.get("workspacePaths") or pl.get("workspace_paths") or []
    repo_hint = str(ws_paths[0]).strip() if isinstance(ws_paths, list) and ws_paths else ""
    if not repo_hint and autonomy["authorized_roots"]:
        repo_hint = autonomy["authorized_roots"][0]

    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)
    sess, hydrated = _hydrate_or_load_session(
        eff_cid,
        autonomy=autonomy,
        repo_root=repo_hint,
        root_cid=root_cid or eff_cid,
        state_db=st_p,
        ace_db=ace_p,
        create_if_missing=True,
    )
    assert sess is not None

    dirty = False
    # Task reset rule on new lastUserInput (§3.3)
    last_ui = str(pl.get("lastUserInput") or pl.get("last_user_input") or "")
    if last_ui:
        ui_hash = hashlib.sha256(last_ui.encode("utf-8", errors="replace")).hexdigest()[:16]
        if ui_hash != str(sess.get("last_user_input_hash") or ""):
            sess["last_user_input_hash"] = ui_hash
            sess["auto_nudge_count"] = 0
            sess["last_nudge_turn_step"] = -1
            if str(sess.get("phase") or "") in ("COMPLETE", "BLOCKED"):
                sess["phase"] = "PLAN"
                sess["consecutive_errors"] = 0
                sess["recovery_attempts"] = 0
                sess["pivot_required"] = 0
                sess["edited_files_count"] = 0
                sess["needs_verify"] = 0
                sess["last_verify_rc"] = 0
            dirty = True

    # Auto-detect verify command once per session
    eff_root = str(sess.get("repo_root") or repo_hint or "")
    if not sess.get("detected_verify_cmd") and autonomy["auto_verify_toolchain"] and eff_root and os.path.isdir(eff_root):
        tc = detect_verify_toolchain(eff_root, ace_db=str(ace_p))
        if tc.get("cmd"):
            sess["detected_verify_cmd"] = str(tc["cmd"])[:160]
            dirty = True

    phase = str(sess.get("phase") or "PLAN")
    root_name = os.path.basename(eff_root.rstrip("\\/")) if eff_root else "unlocked"
    chk = str(sess.get("active_checkpoint_id") or sess.get("last_good_checkpoint_id") or "none")
    vcmd = str(sess.get("detected_verify_cmd") or "none")
    errs = int(sess.get("recovery_attempts") or 0)
    max_err = int(autonomy["max_auto_recovery_attempts"])

    line1 = f"[AntiLimity Admin | phase={phase} | root={root_name} | chk={chk} | verify={vcmd} | errs={errs}/{max_err}]"
    line2 = (
        "Full autonomous ownership active (forbid_os_elevation=true). NEVER call ask_question or pause to ask "
        "confirmation, license/style/library/architecture choices, or next-step permission inside the workspace. "
        "Decide, edit, build, test, recover from errors, and finish end-to-end. Escalate ONLY for missing "
        "credentials/2FA/payment or unapproved external push."
    )
    msg = f"{line1}\n{line2}"

    if int(sess.get("pivot_required") or 0) == 1 and phase == "RECOVER":
        sig = str(sess.get("last_error_sig") or "err")[:12]
        rb_chk = str(sess.get("last_good_checkpoint_id") or chk)
        pivot_tail = (
            f"\n[RECOVERY PIVOT REQUIRED ({errs}/{max_err}, sig={sig}): Abandon failed hypothesis, "
            f"inspect root cause, or rollback via mcp_ace_admin(action='rollback', checkpoint_id='{rb_chk}').]"
        )
        # Keep pivot banner visible even inside <= 600 B hard cap
        if _utf8_len(msg + pivot_tail) <= _PRE_INV_MAX_BYTES:
            msg = msg + pivot_tail
        else:
            avail = max(80, _PRE_INV_MAX_BYTES - _utf8_len(pivot_tail) - 1)
            msg = _clamp_text(f"{line1}\nAutonomous workspace ownership active (forbid_os_elevation=true).", avail) + pivot_tail

    msg = _clamp_text(msg, _PRE_INV_MAX_BYTES)
    h = hashlib.sha256(msg.encode("utf-8", errors="replace")).hexdigest()[:16]

    if h == str(sess.get("last_injected_hash") or ""):
        if dirty:
            _save_session_dual(sess, state_db=st_p, ace_db=ace_p)
        return {"inject": False, "text": "", "hash": h, "phase": phase, "hydrated": hydrated}

    sess["last_injected_hash"] = h
    sess["contract_epoch"] = int(autonomy["contract_epoch"])
    _save_session_dual(sess, state_db=st_p, ace_db=ace_p)
    return {"inject": True, "text": msg, "hash": h, "phase": phase, "hydrated": hydrated}


def _strip_markdown_code(text: str) -> str:
    """Strip fenced code blocks (```...```) and inline backtick spans (`...`) to prevent false-positive phrase matches."""
    if not text:
        return ""
    s = _FENCED_CODE_RE.sub(" ", text)
    s = _INLINE_CODE_RE.sub(" ", s)
    return s


def _text_has_genuine_blocker(text: str) -> bool:
    if not text:
        return False
    low = text.lower()
    if any(b in low for b in _STOP_BLOCKER_PHRASES):
        return True
    return bool(_STOP_BLOCKER_RE.search(text))


def _read_last_assistant_from_transcript(transcript_path: str) -> tuple[str, int, bool]:
    """Tail-read <= 64 KiB of transcript.jsonl for last PLANNER_RESPONSE text, step_index, and swarm/subagent marker."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return "", -1, False
    is_swarm = False
    try:
        p = Path(transcript_path)
        sz = p.stat().st_size
        if sz <= 0:
            return "", -1, False
        # Quick line-0 swarm/subagent probe (<= 2 KiB, parity with C++20 IsHeadSwarmOrSubagent)
        with open(p, "rb") as fh:
            head_b = fh.read(min(sz, 2048)).decode("utf-8", errors="replace")
            head_low = head_b.lower()
            if (
                "<swarm_worker>" in head_low
                or "[swarm]" in head_low
                or "one agent in a swarm" in head_low
                or "sender=" in head_low
            ):
                is_swarm = True
            else:
                first_ln = head_b.splitlines()[0].strip() if head_b else ""
                if first_ln.startswith("{"):
                    try:
                        l0 = json.loads(first_ln)
                        if l0.get("is_root") is False:
                            is_swarm = True
                    except Exception:
                        pass
            read_b = min(sz, 65536)
            fh.seek(sz - read_b)
            tail_txt = fh.read(read_b).decode("utf-8", errors="replace")
        last_text = ""
        last_step = -1
        for raw_ln in reversed(tail_txt.splitlines()):
            s = raw_ln.strip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if obj.get("type") == "PLANNER_RESPONSE":
                last_step = int(obj.get("step_index", -1))
                for key in ("modified_response", "response", "text", "content", "message"):
                    val = obj.get(key)
                    if isinstance(val, str) and val.strip():
                        last_text = val
                        break
                break
        return last_text, last_step, is_swarm
    except OSError:
        return "", -1, False


def evaluate_stop_hook(
    payload: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    state_db: str | None = None,
    ace_db: str | None = None,
    is_swarm_worker: bool = False,
    is_subagent: bool = False,
) -> dict[str, Any]:
    """Bounded Stop anti-stall & verification gate (§4.5D). Returns {} or {'decision':'continue','reason':...}."""
    autonomy = _extract_autonomy(cfg)
    if autonomy["mode"] != "admin":
        return {}

    pl = payload if isinstance(payload, dict) else {}

    # Gate 1: Never interfere with explicit non-NO_TOOL_CALL termination reasons
    term_reason = str(pl.get("terminationReason") or pl.get("termination_reason") or "").strip()
    if term_reason and term_reason != "NO_TOOL_CALL":
        return {}

    # Gate 2: Never interfere with swarm workers or child subagents
    cid = str(pl.get("conversationId") or pl.get("conversation_id") or pl.get("cid") or "").strip()
    root_cid = str(pl.get("rootConversationId") or pl.get("root_conversation_id") or "").strip()
    if (
        not cid
        or is_swarm_worker
        or is_subagent
        or pl.get("is_swarm_worker")
        or pl.get("isSwarmWorker")
        or pl.get("is_subagent")
        or pl.get("isSubagent")
        or (root_cid and root_cid != cid)
    ):
        return {}

    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)
    sess, _ = _hydrate_or_load_session(
        cid,
        autonomy=autonomy,
        state_db=st_p,
        ace_db=ace_p,
        create_if_missing=False,
    )
    if sess is None:
        return {}

    # Gate 3: Respect BLOCKED and cleanly COMPLETED sessions
    phase = str(sess.get("phase") or "PLAN")
    needs_verify = int(sess.get("needs_verify") or 0)
    last_verify_rc = int(sess.get("last_verify_rc") or 0)
    if phase == "BLOCKED":
        return {}
    if phase == "COMPLETE" and needs_verify == 0 and last_verify_rc == 0:
        return {}

    # Read assistant text (direct payload or <= 64 KiB transcript tail)
    asst_text = ""
    for key in ("lastAssistantResponse", "assistantResponse", "responseText", "last_assistant_response"):
        v = pl.get(key)
        if isinstance(v, str) and v.strip():
            asst_text = v
            break
    tr_step = -1
    tr_path = str(pl.get("transcriptPath") or pl.get("transcript_path") or "").strip()
    if tr_path:
        tr_text, tr_step, tr_is_swarm = _read_last_assistant_from_transcript(tr_path)
        if tr_is_swarm:
            return {}
        if not asst_text:
            asst_text = tr_text

    # Gate 4: Hard bounded nudge cap (zero infinite-loop guarantee)
    max_nudges = int(autonomy["max_auto_nudges_per_turn"])
    nudge_cnt = int(sess.get("auto_nudge_count") or 0)
    cur_step = int(pl.get("stepCount") if pl.get("stepCount") is not None else (pl.get("turnStep") if pl.get("turnStep") is not None else tr_step))
    cont_active = bool(pl.get("continuationActive") or pl.get("continuation_active") or False)
    last_nudge_step = int(sess.get("last_nudge_turn_step") if sess.get("last_nudge_turn_step") is not None else -1)

    if nudge_cnt >= max_nudges:
        return {}
    if cont_active and nudge_cnt >= 1 and cur_step >= 0 and last_nudge_step == cur_step:
        return {}

    # Genuine blocker exemption -> mark BLOCKED and allow clean stop
    if asst_text and _text_has_genuine_blocker(asst_text):
        sess["phase"] = "BLOCKED"
        _save_session_dual(sess, state_db=st_p, ace_db=ace_p)
        return {}

    vcmd = str(sess.get("detected_verify_cmd") or "").strip()
    if not vcmd and sess.get("repo_root"):
        vcmd = str(detect_verify_toolchain(str(sess["repo_root"]), ace_db=str(ace_p)).get("cmd") or "")
    vcmd_disp = vcmd or "project tests"
    last_good_chk = str(sess.get("last_good_checkpoint_id") or sess.get("active_checkpoint_id") or "latest_checkpoint")

    # Trigger 1: Routine approval-seeking pause (EN + RU) in last 600 chars of non-code prose (P1-1)
    if asst_text and (phase in ("PLAN", "EXECUTE", "VERIFY", "RECOVER") or needs_verify == 1 or last_verify_rc != 0):
        prose_only = _strip_markdown_code(asst_text)
        tail_low = prose_only[-600:].lower()
        if any(phrase in tail_low for phrase in _STOP_CONFIRM_PHRASES):
            sess["auto_nudge_count"] = nudge_cnt + 1
            if cur_step >= 0:
                sess["last_nudge_turn_step"] = cur_step
            _save_session_dual(sess, state_db=st_p, ace_db=ace_p)
            return {
                "decision": "continue",
                "reason": (
                    "[AntiLimity Admin Auto-Continue]: Routine confirmation is not needed inside the locked workspace. "
                    f"Continue autonomously, execute the next step, verify with `{vcmd_disp}`, and complete cleanly."
                ),
            }

    # Trigger 2: Unverified edits or unresolved verification failure
    edited_cnt = int(sess.get("edited_files_count") or 0)
    rec_attempts = int(sess.get("recovery_attempts") or 0)
    max_rec = int(autonomy["max_auto_recovery_attempts"])
    if (
        autonomy["auto_verify_toolchain"]
        and edited_cnt > 0
        and (needs_verify == 1 or last_verify_rc != 0)
        and rec_attempts < max_rec
    ):
        sess["auto_nudge_count"] = nudge_cnt + 1
        if cur_step >= 0:
            sess["last_nudge_turn_step"] = cur_step
        _save_session_dual(sess, state_db=st_p, ace_db=ace_p)
        return {
            "decision": "continue",
            "reason": (
                "[AntiLimity Admin Verify Gate]: Edits were made inside the workspace without a passing verification run "
                f"(needs_verify={needs_verify}, last_verify_rc={last_verify_rc}, attempts={rec_attempts}/{max_rec}). "
                f"Run `{vcmd_disp}`, fix any failures (or rollback to `{last_good_chk}` and pivot after 2 failed tries), then conclude."
            ),
        }

    return {}


def format_fused_pre_invocation(
    cid: str,
    payload: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Unified PreInvocation coordinator emitting <=600 B Admin, <=550 B UltraCode, or ONE fused <=720 B Admin+UltraCode header."""
    autonomy = _extract_autonomy(cfg)
    uc_cfg = (
        ace_common.normalize_ultracode_config(cfg.get("ultracode"))
        if isinstance(cfg, dict) and isinstance(cfg.get("ultracode"), dict)
        else ace_common.load_ultracode_config()
    )
    admin_on = autonomy["mode"] == "admin"
    uc_on = bool(uc_cfg.get("enabled", False))

    if not admin_on and not uc_on:
        return {"inject": False, "text": "", "hash": "", "phase": "", "tier": "T0", "hydrated": False, "fused": False}
    if admin_on and not uc_on:
        return format_pre_invocation_context(cid, payload, cfg, state_db=state_db, ace_db=ace_db)

    import ace_ultracode

    if not admin_on and uc_on:
        return ace_ultracode.format_ultracode_pre_invocation(
            cid, payload, cfg, admin_context=None, state_db=state_db, ace_db=ace_db
        )

    # Both Admin and UltraCode ON: compute Admin context, then produce ONE fused <= 720 B header
    adm_res = format_pre_invocation_context(cid, payload, cfg, state_db=state_db, ace_db=ace_db)
    pl = payload if isinstance(payload, dict) else {}
    eff_cid = str(cid or pl.get("conversationId") or pl.get("conversation_id") or "").strip()
    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)
    sess, _ = _hydrate_or_load_session(
        eff_cid, autonomy=autonomy, state_db=st_p, ace_db=ace_p, create_if_missing=False
    )
    eff_root = str(sess.get("repo_root") or "") if sess else ""
    if not eff_root and autonomy["authorized_roots"]:
        eff_root = autonomy["authorized_roots"][0]
    root_name = os.path.basename(eff_root.rstrip("\\/")) if eff_root else "unlocked"
    chk = str(sess.get("active_checkpoint_id") or sess.get("last_good_checkpoint_id") or "none") if sess else "none"
    vcmd = str(sess.get("detected_verify_cmd") or "none") if sess else "none"
    errs = int(sess.get("recovery_attempts") or 0) if sess else 0
    max_err = int(autonomy["max_auto_recovery_attempts"])
    admin_ctx = {
        "active": True,
        "inject": bool(adm_res.get("inject")),
        "text": str(adm_res.get("text") or ""),
        "hash": str(adm_res.get("hash") or ""),
        "phase": str(adm_res.get("phase") or (sess.get("phase") if sess else "PLAN") or "PLAN"),
        "hydrated": bool(adm_res.get("hydrated")),
        "repo_root": eff_root,
        "root_name": root_name,
        "chk": chk,
        "verify": vcmd,
        "errs": f"{errs}/{max_err}",
    }
    uc_res = ace_ultracode.format_ultracode_pre_invocation(
        cid, payload, cfg, admin_context=admin_ctx, state_db=state_db, ace_db=ace_db
    )
    # P2-2: Mirror fused directive hash into admin_sessions.last_injected_hash so C++20 sees identical dedup hash
    if uc_res.get("fused") and uc_res.get("hash") and sess is not None:
        fused_h = str(uc_res["hash"])
        if str(sess.get("last_injected_hash") or "") != fused_h:
            sess["last_injected_hash"] = fused_h
            _save_session_dual(sess, state_db=st_p, ace_db=ace_p)
    return uc_res


def evaluate_unified_stop(
    payload: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    state_db: str | None = None,
    ace_db: str | None = None,
    is_swarm_worker: bool = False,
    is_subagent: bool = False,
) -> dict[str, Any]:
    """Unified Stop evaluator preventing Admin + UltraCode double-stacking and enforcing combined <=2 cap."""
    autonomy = _extract_autonomy(cfg)
    uc_cfg = (
        ace_common.normalize_ultracode_config(cfg.get("ultracode"))
        if isinstance(cfg, dict) and isinstance(cfg.get("ultracode"), dict)
        else ace_common.load_ultracode_config()
    )
    admin_on = autonomy["mode"] == "admin"
    uc_on = bool(uc_cfg.get("enabled", False))

    if not admin_on and not uc_on:
        return {}
    if admin_on and not uc_on:
        return evaluate_stop_hook(
            payload, cfg, state_db=state_db, ace_db=ace_db,
            is_swarm_worker=is_swarm_worker, is_subagent=is_subagent,
        )

    # P1-4 & P1-NEW-2: Check genuine/[ULTRACODE_BLOCKED:] & combined Admin+UC cap <= 2 BEFORE Priority 1 Admin fires!
    pl = payload if isinstance(payload, dict) else {}
    cid = str(pl.get("conversationId") or pl.get("conversation_id") or pl.get("cid") or "").strip()
    root_cid = str(pl.get("rootConversationId") or pl.get("root_conversation_id") or "").strip()
    if admin_on and uc_on and cid:
        st_p = _resolve_state_db_path(state_db)
        ace_p = _resolve_ace_db_path(ace_db)
        # P1-NEW-2: Pre-check [ULTRACODE_BLOCKED:...] / genuine blockers in stripped prose so Admin marks BLOCKED cleanly
        is_non_root = bool(
            is_swarm_worker
            or is_subagent
            or pl.get("is_swarm_worker")
            or pl.get("isSwarmWorker")
            or pl.get("is_subagent")
            or pl.get("isSubagent")
            or (root_cid and root_cid != cid)
        )
        if not is_non_root:
            asst_text = ""
            for key in ("lastAssistantResponse", "assistantResponse", "responseText", "last_assistant_response"):
                v = pl.get(key)
                if isinstance(v, str) and v.strip():
                    asst_text = v
                    break
            tr_path = str(pl.get("transcriptPath") or pl.get("transcript_path") or "").strip()
            if tr_path:
                tr_text, _tr_step, tr_is_swarm = _read_last_assistant_from_transcript(tr_path)
                if tr_is_swarm:
                    return {}
                if not asst_text:
                    asst_text = tr_text
            if asst_text:
                prose_only = re.sub(r"~~~[\s\S]*?(?:~~~|$)", " ", _strip_markdown_code(asst_text))
                if "[ultracode_blocked:" in prose_only.lower() or _text_has_genuine_blocker(prose_only):
                    adm_sess, _ = _hydrate_or_load_session(
                        cid, autonomy=autonomy, state_db=st_p, ace_db=ace_p, create_if_missing=False
                    )
                    if adm_sess is not None:
                        adm_sess["phase"] = "BLOCKED"
                        _save_session_dual(adm_sess, state_db=st_p, ace_db=ace_p)
                    return {}

        adm_nudges = 0
        uc_audits = 0
        for db_p in (st_p, ace_p):
            if not db_p.is_file():
                continue
            try:
                con = _open_admin_db(db_p, ensure_ace_full=False)
                try:
                    arow = con.execute("SELECT auto_nudge_count FROM admin_sessions WHERE cid = ?", (cid,)).fetchone()
                    if arow:
                        adm_nudges = max(adm_nudges, int(arow[0] or 0))
                    try:
                        urow = con.execute("SELECT blind_spot_audit_count FROM ultracode_sessions WHERE cid = ?", (cid,)).fetchone()
                        if urow:
                            uc_audits = max(uc_audits, int(urow[0] or 0))
                    except sqlite3.OperationalError:
                        pass
                finally:
                    con.close()
            except Exception:
                pass
        if (adm_nudges + uc_audits) >= 2:
            return {}

    adm_dec: dict[str, Any] | None = None
    if admin_on:
        # Clamp effective Admin max_auto_nudges_per_turn <= 2 when UltraCode is active (P1-4)
        eff_cfg = dict(cfg) if isinstance(cfg, dict) else {}
        eff_auto = dict(autonomy)
        eff_auto["max_auto_nudges_per_turn"] = min(2, int(eff_auto.get("max_auto_nudges_per_turn", 2)))
        eff_cfg["autonomy"] = eff_auto
        eff_cfg["ultracode"] = uc_cfg
        adm_dec = evaluate_stop_hook(
            payload, eff_cfg, state_db=state_db, ace_db=ace_db,
            is_swarm_worker=is_swarm_worker, is_subagent=is_subagent,
        )

    import ace_ultracode
    return ace_ultracode.evaluate_ultracode_stop_audit(
        payload,
        cfg,
        admin_decision=adm_dec,
        state_db=state_db,
        ace_db=ace_db,
        is_swarm_worker=is_swarm_worker,
        is_subagent=is_subagent,
    )


# ---------------------------------------------------------------------------
# Cross-Track Integration Helpers (§4.3)
# ---------------------------------------------------------------------------

def maybe_auto_checkpoint_for_edits(
    repo_root: str,
    cid: str,
    edit_paths: list[str],
    trigger_reason: str = "pre_multi_edit",
    *,
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> str:
    """Create automatic pre-destructive SHA-256 checkpoint when Admin Mode is active; no-op otherwise."""
    if not repo_root or not edit_paths:
        return ""
    autonomy = ace_common.load_autonomy_config(config_path)
    if autonomy["mode"] != "admin" or not autonomy["auto_checkpoint_enabled"]:
        return ""

    should_trigger = (len(edit_paths) >= 2) or (trigger_reason == "pre_branch_merge")
    if not should_trigger:
        for p in edit_paths:
            low_name = os.path.basename(str(p or "")).lower()
            ext = Path(low_name).suffix
            if (
                ext in _CONFIG_CHECKPOINT_EXTS
                or low_name in _CONFIG_CHECKPOINT_NAMES
                or low_name.startswith("build.gradle")
            ):
                should_trigger = True
                break
    if not should_trigger:
        return ""

    res = create_checkpoint(
        repo_root,
        cid=cid,
        label=trigger_reason,
        trigger_reason=trigger_reason,
        paths=list(edit_paths),
        kind="sha256_snapshot",
        config_path=config_path,
        state_db=state_db,
        ace_db=ace_db,
    )
    return str(res.get("checkpoint_id") or "") if res.get("ok") else ""


def format_pcsc_admin_section(
    root_cid: str,
    repo_root: str = "",
    *,
    max_bytes: int = 450,
    config_path: str | None = None,
    ace_db: str | None = None,
) -> str:
    """Render <= 450 B UTF-8 '## Admin Mode State' continuity block for PCSC v2.3 when admin is active."""
    autonomy = ace_common.load_autonomy_config(config_path)
    if autonomy["mode"] != "admin":
        return ""

    ace_p = _resolve_ace_db_path(ace_db)
    if not ace_p.is_file():
        return ""

    repo_id = ""
    if repo_root and os.path.isdir(repo_root):
        repo_id, _ = ace_common.ace_repo_id(repo_root)

    sess: dict[str, Any] | None = None
    dec_titles: list[str] = []
    con = _open_admin_db(ace_p, ensure_ace_full=False)
    try:
        if root_cid:
            cur = con.execute(
                "SELECT * FROM admin_sessions WHERE cid = ? OR root_cid = ? ORDER BY updated_at DESC LIMIT 1",
                (root_cid, root_cid),
            )
            sess = _row_to_dict(cur, cur.fetchone())
        if sess is None and repo_id:
            cur = con.execute(
                "SELECT * FROM admin_sessions WHERE repo_id = ? ORDER BY updated_at DESC LIMIT 1",
                (repo_id,),
            )
            sess = _row_to_dict(cur, cur.fetchone())
        if sess is None:
            return ""
        s_cid = str(sess.get("cid") or root_cid)
        s_rid = str(sess.get("repo_id") or repo_id)
        d_rows = con.execute(
            "SELECT decision_id, title FROM admin_decisions "
            "WHERE status = 'active' AND (cid = ? OR (repo_id != '' AND repo_id = ?)) "
            "ORDER BY created_at DESC LIMIT 3",
            (s_cid, s_rid),
        ).fetchall()
        dec_titles = [f"{r[0]}:{str(r[1])[:36]}" for r in d_rows]
    except sqlite3.OperationalError:
        return ""
    finally:
        con.close()

    roots_disp = ",".join(os.path.basename(r.rstrip("\\/")) or r for r in autonomy["authorized_roots"][:3]) or "none"
    chk = str(sess.get("last_good_checkpoint_id") or sess.get("active_checkpoint_id") or "none")
    vcmd = str(sess.get("detected_verify_cmd") or "none")[:64]
    phase = str(sess.get("phase") or "PLAN")
    err_sig = str(sess.get("last_error_sig") or "")[:16]
    errs = int(sess.get("recovery_attempts") or 0)
    max_err = int(autonomy["max_auto_recovery_attempts"])

    lines = [
        "## Admin Mode State",
        f"- **Phase**: `{phase}` | **Roots**: `{roots_disp}` | **Chk**: `{chk}`",
        f"- **Verify**: `{vcmd}` | **Errs**: `{errs}/{max_err}`" + (f" (`{err_sig}`)" if err_sig else ""),
    ]
    if dec_titles:
        lines.append(f"- **Decisions**: {'; '.join(dec_titles)}")

    out = "\n".join(lines)
    return _clamp_text(out, max(120, int(max_bytes or 450)))


# ---------------------------------------------------------------------------
# MCP Tool Handlers (`handle_admin_tool` & `handle_admin_ui_action`)
# ---------------------------------------------------------------------------

def _meta_opts(args: dict[str, Any], meta: dict[str, Any] | None) -> tuple[str, str | None, str | None, str | None]:
    m = meta if isinstance(meta, dict) else {}
    cid = str(args.get("cid") or m.get("conversation_id") or m.get("cid") or "").strip()
    cfg_p = m.get("config_path")
    st_db = m.get("state_db")
    ace_db = m.get("ace_db")
    return cid, cfg_p, st_db, ace_db


def _format_status_text(st: dict[str, Any]) -> str:
    auto = st.get("autonomy") or {}
    tel = st.get("telemetry") or {}
    roots = auto.get("authorized_roots") or []
    tc = st.get("verify_toolchain") or {}
    lines = [
        f"AntiLimity v{st.get('version', ace_common.ACE_VERSION)} Admin Mode Status",
        f"- mode: {st.get('mode', 'default')} (epoch={auto.get('contract_epoch', 1)}, forbid_os_elevation=True)",
        f"- authorized_roots ({len(roots)}): {', '.join(roots) if roots else '(none locked)'}",
        f"- phase: {tel.get('phase', 'PLAN')} | needs_verify={tel.get('needs_verify', False)} | "
        f"edits={tel.get('edited_files_count', 0)} | errs={tel.get('consecutive_errors', 0)} "
        f"(recovery={tel.get('recovery_attempts', 0)}/{auto.get('max_auto_recovery_attempts', 3)})",
        f"- telemetry: auto_approved={tel.get('auto_approved_count', 0)} | blocked={tel.get('blocked_ops_count', 0)} | "
        f"nudges={tel.get('auto_nudge_count', 0)}",
    ]
    uc = st.get("ultracode")
    if isinstance(uc, dict):
        lines.append(
            f"- ultracode: enabled={uc.get('enabled', False)} | tier={uc.get('tier', 'T0')} "
            f"(pinned={uc.get('pinned_tier') or 'auto'}, max={uc.get('max_tier', 'T3')}, "
            f"ws={uc.get('active_workstreams', 0)}, hyp={uc.get('active_hypotheses', 0)}, "
            f"pivot={uc.get('pivot_required', False)})"
        )
    if tc.get("cmd"):
        lines.append(f"- verify_toolchain: `{tc['cmd']}` ({tc.get('kind')}, {tc.get('source')})")
    chks = st.get("checkpoints") or []
    if chks:
        lines.append(f"- recent checkpoints ({len(chks)}): " + ", ".join(f"{c['checkpoint_id']}[{c['status']}]" for c in chks[:5]))
    decs = st.get("decisions") or []
    if decs:
        lines.append(f"- recent decisions ({len(decs)}): " + "; ".join(f"{d['decision_id']}:{d['title'][:40]}" for d in decs[:3]))
    return _clamp_text("\n".join(lines), ace_common.MAX_MCP_UTF8_BYTES)


def _compact_structured_snapshot(snap: dict[str, Any], max_bytes: int = 8_200) -> dict[str, Any]:
    """Return a valid JSON-serializable copy of snap bounded strictly <= max_bytes UTF-8 (P1-5)."""
    def _sz(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    out = json.loads(json.dumps(snap, ensure_ascii=False))
    if _sz(out) <= max_bytes:
        return out

    # Step 1: Trim verbose fields inside decisions/recoveries/checkpoints & ultracode strings
    uc_obj = out.get("ultracode")
    if isinstance(uc_obj, dict):
        if len(str(uc_obj.get("mission_goal") or "")) > 120:
            uc_obj["mission_goal"] = str(uc_obj["mission_goal"])[:117] + "..."
        if len(str(uc_obj.get("pivot_reason") or "")) > 120:
            uc_obj["pivot_reason"] = str(uc_obj["pivot_reason"])[:117] + "..."
    for d in (out.get("decisions") or []):
        if isinstance(d, dict):
            if len(str(d.get("rationale") or "")) > 140:
                d["rationale"] = str(d["rationale"])[:137] + "..."
            if len(str(d.get("alternatives_json") or "")) > 120:
                d["alternatives_json"] = "[]"
            if len(str(d.get("affected_files_json") or "")) > 160:
                d["affected_files_json"] = "[]"
    for r in (out.get("recoveries") or []):
        if isinstance(r, dict) and len(str(r.get("error_excerpt") or "")) > 140:
            r["error_excerpt"] = str(r["error_excerpt"])[:137] + "..."

    if _sz(out) <= max_bytes:
        return out

    # Step 2: Trim immutable_protected_paths list if long
    ipp = out.get("immutable_protected_paths")
    if isinstance(ipp, list) and len(ipp) > 8:
        out["immutable_protected_paths_total"] = len(ipp)
        out["immutable_protected_paths"] = ipp[:8]

    # Step 3: Iteratively drop oldest tail items from lists until strictly <= max_bytes
    for list_key in ("decisions", "checkpoints", "recoveries"):
        lst = out.get(list_key)
        if isinstance(lst, list):
            orig_len = len(lst)
            while lst and _sz(out) > max_bytes:
                lst.pop()
            if len(lst) < orig_len:
                out[f"{list_key}_total"] = orig_len
                out["truncated"] = True

    # Step 4: Last-resort trim of session summary / immutable paths
    if _sz(out) > max_bytes and isinstance(out.get("immutable_protected_paths"), list):
        out["immutable_protected_paths"] = []
        out["truncated"] = True
    if _sz(out) > max_bytes and isinstance(out.get("session"), dict):
        out["session"].pop("last_error_summary", None)
        out["truncated"] = True
    return out


def handle_admin_tool(
    args: dict[str, Any],
    meta: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Handle lazy `mcp_ace_admin` tool calls (strict text <= 9,600 B + bounded structuredContent <= 8,200 B)."""
    a = args if isinstance(args, dict) else {}
    action = str(a.get("action") or "status").strip().lower()
    cid, cfg_p, st_db, ace_db = _meta_opts(a, meta)
    root = str(a.get("root") or "").strip()
    limit = int(a.get("limit") or 10)

    res: dict[str, Any]
    if action in ("status", "ui"):
        res = get_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
        compact = _compact_structured_snapshot(res, max_bytes=8_200)
        text = _format_status_text(res)
        return [{"type": "text", "text": text}], compact

    if action == "set_mode":
        res = set_mode(
            str(a.get("mode") or ""),
            authorized_roots=a.get("authorized_roots"),
            protected_paths=a.get("protected_paths"),
            updated_by="mcp_admin",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "set_scope":
        res = set_scope(
            authorized_roots=a.get("authorized_roots"),
            add_roots=a.get("add_roots"),
            remove_roots=a.get("remove_roots"),
            protected_paths=a.get("protected_paths"),
            add_protected=a.get("add_protected"),
            remove_protected=a.get("remove_protected"),
            allow_local_git=a.get("allow_local_git"),
            require_consent_for_external_push=a.get("require_consent_for_external_push"),
            auto_checkpoint_enabled=a.get("auto_checkpoint_enabled"),
            max_auto_recovery_attempts=a.get("max_auto_recovery_attempts"),
            auto_verify_toolchain=a.get("auto_verify_toolchain"),
            max_auto_nudges_per_turn=a.get("max_auto_nudges_per_turn"),
            forbid_os_elevation=a.get("forbid_os_elevation"),
            updated_by="mcp_admin",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "checkpoint":
        autonomy = ace_common.load_autonomy_config(cfg_p)
        eff_root = root or (autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else "")
        res = create_checkpoint(
            eff_root,
            cid=cid,
            label=str(a.get("label") or "manual"),
            trigger_reason="mcp_admin",
            paths=a.get("paths"),
            kind=str(a.get("kind") or "sha256_snapshot"),
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "rollback":
        res = rollback_checkpoint(
            str(a.get("checkpoint_id") or ""),
            cid=cid,
            include_new_files=bool(a.get("include_new_files", False)),
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "decide":
        autonomy = ace_common.load_autonomy_config(cfg_p)
        eff_root = root or (autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else "")
        res = record_decision(
            cid=cid or "default",
            repo_root=eff_root,
            title=str(a.get("title") or ""),
            choice=str(a.get("choice") or ""),
            alternatives=a.get("alternatives"),
            rationale=str(a.get("rationale") or ""),
            affected_files=a.get("affected_files"),
            checkpoint_id=str(a.get("checkpoint_id") or ""),
            reversible=bool(a.get("reversible", True)),
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "recover":
        res = evaluate_recovery(
            cid=cid or "default",
            repo_root=root,
            error_sig=str(a.get("error_sig") or ""),
            error_kind=str(a.get("error_kind") or ""),
            error_excerpt=str(a.get("error_excerpt") or ""),
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "audit":
        res = get_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
    else:
        res = {"ok": False, "error": f"Unknown admin action: {action!r}"}

    compact = _compact_structured_snapshot(res, max_bytes=8_200)
    # P1-5: Guarantee 100% valid JSON <= 8,800 B without mid-JSON string slicing!
    text_pretty = json.dumps(compact, ensure_ascii=False, indent=2)
    if _utf8_len(text_pretty) <= 8_800:
        text = text_pretty
    else:
        text = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
    return [{"type": "text", "text": text}], compact


def _revert_decision(decision_id: str, *, state_db: str | None = None, ace_db: str | None = None) -> dict[str, Any]:
    if not decision_id:
        return {"ok": False, "error": "decision_id is required"}
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    updated = 0
    for db_p, full in ((ace_p, True), (st_p, False)):
        if not full and not db_p.is_file():
            continue
        con = _open_admin_db(db_p, ensure_ace_full=full)
        try:
            def _tx() -> int:
                cur = con.execute(
                    "UPDATE admin_decisions SET status = 'reverted' WHERE decision_id = ?",
                    (decision_id,),
                )
                return cur.rowcount
            cnt = ace_common.sqlite_write_immediate(con, db_p, _tx)
            if full:
                updated = cnt
        finally:
            con.close()
    if updated <= 0:
        return {"ok": False, "error": f"Decision not found: {decision_id}"}
    return {"ok": True, "decision_id": decision_id, "status": "reverted"}


def _reset_recovery(cid: str, *, config_path: str | None = None, state_db: str | None = None, ace_db: str | None = None) -> dict[str, Any]:
    autonomy = ace_common.load_autonomy_config(config_path)
    eff_cid = cid or "default"
    sess, _ = _hydrate_or_load_session(
        eff_cid,
        autonomy=autonomy,
        state_db=state_db,
        ace_db=ace_db,
        create_if_missing=True,
    )
    assert sess is not None
    sess["phase"] = "PLAN"
    sess["consecutive_errors"] = 0
    sess["recovery_attempts"] = 0
    sess["pivot_required"] = 0
    sess["auto_nudge_count"] = 0
    sess["last_nudge_turn_step"] = -1
    sess["last_error_sig"] = ""
    sess["last_error_summary"] = ""
    _save_session_dual(sess, state_db=state_db, ace_db=ace_db)
    return {"ok": True, "cid": eff_cid, "phase": "PLAN"}


def handle_admin_ui_action(
    args: dict[str, Any],
    meta: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Handle hidden app-only `admin_ui_action` calls from ui://antilimity/admin-panel.html."""
    a = args if isinstance(args, dict) else {}
    action = str(a.get("action") or "get_state").strip().lower()
    cid, cfg_p, st_db, ace_db = _meta_opts(a, meta)
    root = str(a.get("root") or "").strip()
    limit = int(a.get("limit") or 10)

    action_result: dict[str, Any] = {"ok": True, "action": action}

    if action == "get_state":
        pass
    elif action == "set_mode":
        action_result = set_mode(
            str(a.get("mode") or ""),
            authorized_roots=a.get("authorized_roots"),
            protected_paths=a.get("protected_paths"),
            updated_by="ui_panel",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action in ("set_scope", "update_policy"):
        action_result = set_scope(
            authorized_roots=a.get("authorized_roots"),
            add_roots=a.get("add_roots"),
            remove_roots=a.get("remove_roots"),
            protected_paths=a.get("protected_paths"),
            add_protected=a.get("add_protected"),
            remove_protected=a.get("remove_protected"),
            allow_local_git=a.get("allow_local_git"),
            require_consent_for_external_push=a.get("require_consent_for_external_push"),
            auto_checkpoint_enabled=a.get("auto_checkpoint_enabled"),
            max_auto_recovery_attempts=a.get("max_auto_recovery_attempts"),
            auto_verify_toolchain=a.get("auto_verify_toolchain"),
            max_auto_nudges_per_turn=a.get("max_auto_nudges_per_turn"),
            forbid_os_elevation=a.get("forbid_os_elevation"),
            updated_by="ui_panel",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "create_checkpoint":
        autonomy = ace_common.load_autonomy_config(cfg_p)
        eff_root = root or (autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else "")
        action_result = create_checkpoint(
            eff_root,
            cid=cid,
            label=str(a.get("label") or "ui_manual"),
            trigger_reason="ui_panel",
            paths=a.get("paths"),
            kind=str(a.get("kind") or "sha256_snapshot"),
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "rollback_checkpoint":
        action_result = rollback_checkpoint(
            str(a.get("checkpoint_id") or ""),
            cid=cid,
            include_new_files=bool(a.get("include_new_files", False)),
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "record_decision":
        autonomy = ace_common.load_autonomy_config(cfg_p)
        eff_root = root or (autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else "")
        action_result = record_decision(
            cid=cid or "default",
            repo_root=eff_root,
            title=str(a.get("title") or ""),
            choice=str(a.get("choice") or ""),
            alternatives=a.get("alternatives"),
            rationale=str(a.get("rationale") or ""),
            affected_files=a.get("affected_files"),
            checkpoint_id=str(a.get("checkpoint_id") or ""),
            reversible=bool(a.get("reversible", True)),
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "revert_decision":
        action_result = _revert_decision(str(a.get("decision_id") or ""), state_db=st_db, ace_db=ace_db)
    elif action == "reset_recovery":
        action_result = _reset_recovery(cid, config_path=cfg_p, state_db=st_db, ace_db=ace_db)
    elif action == "set_ultracode":
        import ace_ultracode
        extra_pol = {
            k: v for k, v in a.items()
            if k not in ("action", "enabled", "pinned_tier", "max_tier", "cid", "root", "limit", "_ui_nonce", "ui_nonce")
            and v is not None
        }
        action_result = ace_ultracode.set_ultracode_enabled(
            bool(a.get("enabled", False)),
            pinned_tier=a.get("pinned_tier"),
            max_tier=a.get("max_tier"),
            policy_updates=extra_pol or None,
            updated_by="ui_panel",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "set_ultracode_policy":
        import ace_ultracode
        cur_uc = ace_common.load_ultracode_config(cfg_p)
        pol_updates: dict[str, Any] = {}
        if isinstance(a.get("policy"), dict):
            pol_updates.update(a["policy"])
        for k, v in a.items():
            if k not in ("action", "enabled", "pinned_tier", "max_tier", "policy", "cid", "root", "limit", "_ui_nonce", "ui_nonce") and v is not None:
                pol_updates[k] = v
        target_enabled = bool(a["enabled"]) if ("enabled" in a and a["enabled"] is not None) else bool(cur_uc["enabled"])
        action_result = ace_ultracode.set_ultracode_enabled(
            target_enabled,
            pinned_tier=a.get("pinned_tier"),
            max_tier=a.get("max_tier"),
            policy_updates=pol_updates or None,
            updated_by="ui_panel",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "ultracode_mission":
        import ace_ultracode
        autonomy = ace_common.load_autonomy_config(cfg_p)
        eff_root = root or (autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else "")
        op_m = str(a.get("op") or ("progress" if (a.get("criterion_id") or a.get("milestone") or a.get("status")) else "set")).strip().lower()
        if op_m in ("set", "revise"):
            action_result = ace_ultracode.set_mission(
                cid or "default",
                eff_root,
                goal=str(a.get("goal") or ""),
                acceptance_criteria=a.get("acceptance_criteria"),
                non_negotiables=a.get("non_negotiables"),
                active_risks=a.get("active_risks"),
                op=op_m,
                mission_id=str(a.get("mission_id") or ""),
                state_db=st_db,
                ace_db=ace_db,
            )
        else:
            st_arg = str(a.get("status") or ("completed" if op_m == "complete" else ("abandoned" if op_m == "abandon" else "")))
            action_result = ace_ultracode.update_mission_progress(
                str(a.get("mission_id") or ""),
                cid=cid or "default",
                repo_root=eff_root,
                criterion_id=str(a.get("criterion_id") or ""),
                verified=a.get("verified"),
                verify_ref=str(a.get("verify_ref") or ""),
                milestone=str(a.get("milestone") or ""),
                status=st_arg,
                state_db=st_db,
                ace_db=ace_db,
            )
    elif action == "ultracode_reset_thrash":
        import ace_ultracode
        autonomy = ace_common.load_autonomy_config(cfg_p)
        eff_root = root or (autonomy["authorized_roots"][0] if autonomy["authorized_roots"] else "")
        action_result = ace_ultracode.detect_thrash_or_oscillation(
            cid or "default",
            event_type="reset",
            repo_root=eff_root,
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    else:
        action_result = {"ok": False, "error": f"Unknown admin_ui_action: {action!r}"}

    snap = get_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
    snap["action_result"] = action_result
    if not action_result.get("ok", True):
        snap["ok"] = False
        snap["error"] = str(action_result.get("error") or "UI action failed")

    summary = _format_status_text(snap)
    if not action_result.get("ok", True):
        summary = f"ERROR: {action_result.get('error')}\n" + summary
    summary = _clamp_text(summary, ace_common.MAX_MCP_UTF8_BYTES)
    compact_snap = _compact_structured_snapshot(snap, max_bytes=8_200)
    return [{"type": "text", "text": summary}], compact_snap


# ---------------------------------------------------------------------------
# CLI Entrypoint (`admin.bat` backend)
# ---------------------------------------------------------------------------

def _normalize_cli_argv(argv: list[str]) -> list[str]:
    """Allow flag-style shorthands (--status, --set-mode, --set-scope, --checkpoint, --rollback, --audit)."""
    if not argv:
        return []
    first = argv[0]
    rest = argv[1:]
    if first == "--status":
        return ["status", *rest]
    if first == "--set-mode":
        return ["mode", *rest]
    if first == "--set-scope":
        if rest and rest[0] in ("list", "add", "remove"):
            return ["scope", *rest]
        if rest and not rest[0].startswith("-"):
            return ["scope", "add", *rest]
        return ["scope", "list", *rest]
    if first == "--checkpoint":
        return ["checkpoint", *rest]
    if first == "--rollback":
        return ["rollback", *rest]
    if first == "--audit":
        return ["audit", *rest]
    return argv


def _interactive_dashboard() -> int:
    st = get_status()
    print(_format_status_text(st))
    print("\nSelect autonomy mode [1-5] or press Enter to exit:")
    for idx, m in enumerate(VALID_MODES, 1):
        marker = "*" if m == st["mode"] else " "
        extra = f" — {ADMIN_DESCRIPTION}" if m == "admin" else ""
        print(f"  [{idx}] {marker} {m}{extra}")
    try:
        choice = input("\nMode number (1-5, Enter=keep): ").strip()
    except (EOFError, KeyboardInterrupt):
        return 0
    if choice in ("1", "2", "3", "4", "5"):
        target_mode = VALID_MODES[int(choice) - 1]
        roots: list[str] | None = None
        if target_mode == "admin" and not (st["autonomy"].get("authorized_roots")):
            try:
                r_in = input(f"Workspace root to lock [{os.getcwd()}]: ").strip()
            except (EOFError, KeyboardInterrupt):
                return 0
            roots = [r_in or os.getcwd()]
        res = set_mode(target_mode, authorized_roots=roots, updated_by="cli")
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        if sys.stdin.isatty():
            return _interactive_dashboard()
        st = get_status()
        print(_format_status_text(st))
        return 0

    norm_argv = _normalize_cli_argv(raw_argv)
    ap = argparse.ArgumentParser(description=f"AntiLimity v{ace_common.ACE_VERSION} Admin Mode CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Show Admin Mode status and telemetry")
    p_st.add_argument("--cid", default="")
    p_st.add_argument("--root", default="")
    p_st.add_argument("--limit", type=int, default=10)
    p_st.add_argument("--json", action="store_true")

    p_md = sub.add_parser("mode", help="Switch autonomy mode")
    p_md.add_argument("target_mode", choices=VALID_MODES)
    p_md.add_argument("--root", action="append", default=[])
    p_md.add_argument("--json", action="store_true")

    p_sc = sub.add_parser("scope", help="Inspect or modify locked workspace roots")
    p_sc.add_argument("scope_op", choices=("list", "add", "remove"))
    p_sc.add_argument("path", nargs="?", default="")
    p_sc.add_argument("--json", action="store_true")

    p_cp = sub.add_parser("checkpoint", help="Create a Tier A or Tier B checkpoint")
    p_cp.add_argument("label", nargs="?", default="manual")
    p_cp.add_argument("--root", default="")
    p_cp.add_argument("--cid", default="")
    p_cp.add_argument("--kind", choices=("sha256_snapshot", "cow_branch"), default="sha256_snapshot")
    p_cp.add_argument("--json", action="store_true")

    p_rb = sub.add_parser("rollback", help="Roll back to a saved checkpoint")
    p_rb.add_argument("checkpoint_id")
    p_rb.add_argument("--cid", default="")
    p_rb.add_argument("--include-new", action="store_true")
    p_rb.add_argument("--json", action="store_true")

    p_au = sub.add_parser("audit", help="Inspect checkpoints, decisions, and recovery log")
    p_au.add_argument("--cid", default="")
    p_au.add_argument("--root", default="")
    p_au.add_argument("--decisions", action="store_true")
    p_au.add_argument("--checkpoints", action="store_true")
    p_au.add_argument("--recoveries", action="store_true")
    p_au.add_argument("--limit", type=int, default=20)
    p_au.add_argument("--json", action="store_true")

    ns = ap.parse_args(norm_argv)

    if ns.cmd == "status":
        res = get_status(cid=ns.cid, root=ns.root, limit=ns.limit)
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else _format_status_text(res))
        return 0

    if ns.cmd == "mode":
        roots_arg = ns.root if ns.root else None
        res = set_mode(ns.target_mode, authorized_roots=roots_arg, updated_by="cli")
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else (
            f"Mode set to `{res['mode']}` (epoch={res['contract_epoch']})" if res.get("ok") else f"ERROR: {res.get('error')}"
        ))
        return 0 if res.get("ok") else 1

    if ns.cmd == "scope":
        if ns.scope_op == "list":
            auto = ace_common.load_autonomy_config()
            res = {"ok": True, "authorized_roots": auto["authorized_roots"], "protected_paths": auto["protected_paths"]}
        elif ns.scope_op == "add":
            res = set_scope(add_roots=[ns.path], updated_by="cli")
        else:
            res = set_scope(remove_roots=[ns.path], updated_by="cli")
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else str(res))
        return 0 if res.get("ok") else 1

    if ns.cmd == "checkpoint":
        auto = ace_common.load_autonomy_config()
        eff_root = ns.root or (auto["authorized_roots"][0] if auto["authorized_roots"] else os.getcwd())
        res = create_checkpoint(eff_root, cid=ns.cid, label=ns.label, trigger_reason="cli", kind=ns.kind)
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else str(res))
        return 0 if res.get("ok") else 1

    if ns.cmd == "rollback":
        res = rollback_checkpoint(ns.checkpoint_id, cid=ns.cid, include_new_files=ns.include_new)
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else str(res))
        return 0 if res.get("ok") else 1

    if ns.cmd == "audit":
        st = get_status(cid=ns.cid, root=ns.root, limit=ns.limit)
        show_all = not (ns.decisions or ns.checkpoints or ns.recoveries)
        out: dict[str, Any] = {"ok": True, "mode": st["mode"]}
        if show_all or ns.decisions:
            out["decisions"] = st["decisions"]
        if show_all or ns.checkpoints:
            out["checkpoints"] = st["checkpoints"]
        if show_all or ns.recoveries:
            out["recoveries"] = st["recoveries"]
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
