#!/usr/bin/env python3
"""Shared AntiLimity v0.1.4 (ACE) utilities: unified repo identity, source-aware
directory filtering, fail-closed SEC-6..12 path security helpers, Win32
ReadDirectoryChangesW directory watcher, fast file-level repo fingerprinting,
ref-counted handle-safe HotRepoCacheRegistry, hardened SQLite WAL + incremental
vacuum, cache LRU pruning, portable vendor_py312/venv Tree-sitter loading,
per-conn locked BufferedAceStatePool, SHA-256/SHA-1 symbol-body hashing,
Repo World Model 2.0, Admin Mode + UltraCode WAL v12 schemas & config helpers,
Virtual Context Handles (@h:xx), and strict UTF-8 byte clamping.
"""

from __future__ import annotations

import ast
import atexit
import collections
import contextlib
import ctypes
from dataclasses import dataclass
import hashlib
import importlib
import json
import os
import random
import re
import site
import sqlite3
import stat
import struct
import sys
import tempfile
import threading
import time
import warnings
import weakref
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import quote

if os.name == "nt":
    from ctypes import wintypes
else:
    wintypes = None  # type: ignore[assignment]

ACE_VERSION: str = "0.1.4.1"
VALID_AUTONOMY_MODES: tuple[str, ...] = ("request_review", "default", "auto", "turbo", "admin")
VALID_ULTRACODE_TIERS: tuple[str, ...] = ("T0", "T1", "T2", "T3")
ULTRACODE_TABLES: frozenset[str] = frozenset({
    "ultracode_state",
    "ultracode_sessions",
    "ultracode_missions",
    "ultracode_workstreams",
    "ultracode_hypotheses",
    "ultracode_reviews",
})

ADMIN_SCHEMA_SQL: str = """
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
"""
_ADMIN_SCHEMA_STMTS: tuple[str, ...] = tuple(
    stmt.strip() for stmt in ADMIN_SCHEMA_SQL.split(";") if stmt.strip()
)

ULTRACODE_SCHEMA_SQL: str = """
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
_ULTRACODE_SCHEMA_STMTS: tuple[str, ...] = tuple(
    stmt.strip() for stmt in ULTRACODE_SCHEMA_SQL.split(";") if stmt.strip()
)

# Canonical non-colliding HotRepoCacheRegistry slot keys (Fixes B2, B3)
SLOT_REPO_WATCHER: str = "repo_watcher"           # Win32RepoWatcher instance
SLOT_REPO_FP_SNAP: str = "repo_fp_snap"           # prefix f"{SLOT_REPO_FP_SNAP}:{skip_tag}" -> (watch_gen, head_gen, fp_sha1, files_tuple)
SLOT_CONTRACT_CACHE: str = "contract_cache"       # ALWAYS internally thread-safe ContractCache
SLOT_FTS_ENGINE: str = "fts_engine"               # AceFtsEngine
SLOT_FTS: str = SLOT_FTS_ENGINE                   # Canonical alias for FTS engine slot
SLOT_GRAPH_RO: str = "graph_ro"                   # Read-only graph handle slot
SLOT_GRAPH_WATCH_PREFIX: str = "graph_watch_state"  # f"{SLOT_GRAPH_WATCH_PREFIX}:{db_key}" -> dict
SLOT_EXT_ORACLE: str = "ext_oracle"               # ExternalTypeOracle instance
SLOT_MANIFEST_DATA: str = "manifest_data"         # (watch_gen: int, repo_fp: str, mdata: dict)
SLOT_MANIFEST_MD: str = "manifest_md"             # (watch_gen: int, repo_fp: str, req_mb: int, md_text: str)
SLOT_MANIFEST_SNAP: str = "manifest_snap"         # Deprecated alias; if ever stored, strictly 4-tuple (watch_gen, repo_fp, req_mb, md_text)
SLOT_VERIFY_GT: str = "verify_gt"                 # (watch_gen: int, repo_fp: str, gt_obj: Any)
SLOT_WORLD_SNAP_META: str = "world_snap_meta"     # dict {watch_gen, head_gen, git_head, repo_fp, ...}

WORLD_SNAPSHOT_MAX_BYTES: int = 2_800

SCRIPTS_DIR = Path(__file__).resolve().parent


def resolve_ace_cache_dir() -> Path:
    """Resolve ACE cache directory, honoring non-empty ACE_CACHE_DIR env override."""
    raw = str(os.environ.get("ACE_CACHE_DIR", "") or "").strip()
    if raw:
        return Path(os.path.abspath(os.path.expanduser(raw)))
    return SCRIPTS_DIR / "ace_cache"


ACE_CACHE_DIR: Path = resolve_ace_cache_dir()
ACE_STATE_DB: Path = ACE_CACHE_DIR / "ace_state.db"
ACE_PIDS_DIR: Path = ACE_CACHE_DIR / "pids"
ACE_VENV_DIR = SCRIPTS_DIR / ".venv_ace"
ACE_BRANCHES_DIR = Path(tempfile.gettempdir()) / "ace_branches"


def refresh_cache_paths(cache_dir: str | Path | None = None) -> tuple[Path, Path, Path]:
    """Recompute module-level ACE_CACHE_DIR, ACE_STATE_DB, and ACE_PIDS_DIR."""
    global ACE_CACHE_DIR, ACE_STATE_DB, ACE_PIDS_DIR
    resolved = Path(os.path.abspath(os.path.expanduser(os.fspath(cache_dir)))) if cache_dir is not None else resolve_ace_cache_dir()
    ACE_CACHE_DIR = resolved
    ACE_STATE_DB = resolved / "ace_state.db"
    ACE_PIDS_DIR = resolved / "pids"
    return ACE_CACHE_DIR, ACE_STATE_DB, ACE_PIDS_DIR


_AUTONOMY_CACHE_LOCK = threading.Lock()
_AUTONOMY_CACHE: dict[str, tuple[int, int, dict[str, Any]]] = {}


def resolve_admin_config_path(config_path: str | Path | None = None) -> Path:
    """Resolve canonical quota_guard_config.json path honoring env overrides."""
    if config_path is not None and str(config_path).strip():
        return Path(os.path.abspath(os.path.expanduser(os.fspath(config_path))))
    for env_key in ("ACE_ADMIN_CONFIG_PATH", "QUOTA_GUARD_CONFIG_PATH", "QUOTA_GUARD_CONFIG"):
        raw = str(os.environ.get(env_key, "") or "").strip()
        if raw:
            return Path(os.path.abspath(os.path.expanduser(raw)))
    installed = SCRIPTS_DIR.parent / "quota_guard_config.json"
    if installed.is_file():
        return installed
    repo_cfg = SCRIPTS_DIR.parent / "config" / "quota_guard_config.json"
    if repo_cfg.is_file():
        return repo_cfg
    return installed


def resolve_quota_state_db_path(state_db: str | Path | None = None) -> Path:
    """Resolve hot quota_guard state.db path honoring QUOTA_GUARD_STATE_DB env override."""
    if state_db is not None and str(state_db).strip():
        return Path(os.path.abspath(os.path.expanduser(os.fspath(state_db))))
    raw = str(os.environ.get("QUOTA_GUARD_STATE_DB", "") or "").strip()
    if raw:
        return Path(os.path.abspath(os.path.expanduser(raw)))
    return Path(tempfile.gettempdir()) / "agy_quota_guard" / "state.db"


def default_autonomy_config() -> dict[str, Any]:
    """Return canonical AntiLimity v0.1.4 autonomy defaults (forbid_os_elevation always True)."""
    return {
        "mode": "default",
        "authorized_roots": [],
        "protected_paths": [],
        "strict_root_lock": False,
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
    }


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        iv = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, iv))


def _coerce_bool(val: Any, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
    return default


def normalize_autonomy_config(raw: Any) -> dict[str, Any]:
    """Normalize an autonomy config dict, clamping numeric bounds and enforcing forbid_os_elevation=True."""
    cfg = default_autonomy_config()
    if not isinstance(raw, dict):
        return cfg
    mode_raw = str(raw.get("mode", "default") or "default").strip().lower()
    cfg["mode"] = mode_raw if mode_raw in VALID_AUTONOMY_MODES else "default"
    for list_key in ("authorized_roots", "protected_paths"):
        lv = raw.get(list_key)
        if isinstance(lv, list):
            seen: set[str] = set()
            cleaned: list[str] = []
            for item in lv:
                s = str(item or "").strip()
                if s:
                    k = norm_path_key(s)
                    if k not in seen:
                        seen.add(k)
                        cleaned.append(s)
            cfg[list_key] = cleaned
    cfg["strict_root_lock"] = _coerce_bool(raw.get("strict_root_lock"), False)
    cfg["allow_local_git"] = _coerce_bool(raw.get("allow_local_git"), True)
    cfg["require_consent_for_external_push"] = _coerce_bool(
        raw.get("require_consent_for_external_push"), True
    )
    cfg["forbid_os_elevation"] = True  # Immutable fail-closed invariant
    cfg["auto_checkpoint_enabled"] = _coerce_bool(raw.get("auto_checkpoint_enabled"), True)
    cfg["max_auto_recovery_attempts"] = _clamp_int(raw.get("max_auto_recovery_attempts"), 3, 1, 10)
    cfg["auto_verify_toolchain"] = _coerce_bool(raw.get("auto_verify_toolchain"), True)
    cfg["max_auto_nudges_per_turn"] = _clamp_int(raw.get("max_auto_nudges_per_turn"), 2, 0, 4)
    cfg["checkpoint_retention_max"] = _clamp_int(raw.get("checkpoint_retention_max"), 25, 1, 200)
    cfg["checkpoint_max_bytes_mb"] = _clamp_int(raw.get("checkpoint_max_bytes_mb"), 64, 8, 512)
    cfg["post_invocation_fallback"] = _coerce_bool(raw.get("post_invocation_fallback"), False)
    cfg["contract_epoch"] = max(1, _clamp_int(raw.get("contract_epoch"), 1, 1, 1_000_000_000))
    cfg["activated_at"] = max(0, _clamp_int(raw.get("activated_at"), 0, 0, 9_999_999_999))
    cfg["activated_by"] = str(raw.get("activated_by") or "").strip()[:64]
    return cfg


def load_autonomy_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Fast mtime-cached loader for the canonical 'autonomy' block in quota_guard_config.json."""
    cfg_p = resolve_admin_config_path(config_path)
    key = norm_path_key(cfg_p)
    try:
        st = os.stat(cfg_p)
        mtime_ns = int(st.st_mtime_ns)
        size = int(st.st_size)
    except OSError:
        return default_autonomy_config()

    with _AUTONOMY_CACHE_LOCK:
        cached = _AUTONOMY_CACHE.get(key)
        if cached is not None and cached[0] == mtime_ns and cached[1] == size:
            c = dict(cached[2])
            c["authorized_roots"] = list(c["authorized_roots"])
            c["protected_paths"] = list(c["protected_paths"])
            return c

    try:
        raw_obj = json.loads(cfg_p.read_text(encoding="utf-8-sig"))
        autonomy_raw = raw_obj.get("autonomy") if isinstance(raw_obj, dict) else None
        normed = normalize_autonomy_config(autonomy_raw)
    except Exception:
        return default_autonomy_config()

    with _AUTONOMY_CACHE_LOCK:
        if len(_AUTONOMY_CACHE) > 32:
            _AUTONOMY_CACHE.clear()
        snap = dict(normed)
        snap["authorized_roots"] = list(normed["authorized_roots"])
        snap["protected_paths"] = list(normed["protected_paths"])
        _AUTONOMY_CACHE[key] = (mtime_ns, size, snap)
    return normed


def invalidate_autonomy_config_cache(config_path: str | Path | None = None) -> None:
    """Invalidate cached autonomy config snapshot (for immediate visibility after writes)."""
    with _AUTONOMY_CACHE_LOCK:
        if config_path is None:
            _AUTONOMY_CACHE.clear()
        else:
            _AUTONOMY_CACHE.pop(norm_path_key(resolve_admin_config_path(config_path)), None)


def get_autonomy_mode(config_path: str | Path | None = None) -> str:
    """Return active autonomy mode ('request_review'|'default'|'auto'|'turbo'|'admin')."""
    return str(load_autonomy_config(config_path).get("mode") or "default")


_ULTRACODE_CACHE_LOCK = threading.Lock()
_ULTRACODE_CACHE: dict[str, tuple[int, int, dict[str, Any]]] = {}


def default_ultracode_config() -> dict[str, Any]:
    """Return canonical AntiLimity v0.1.4 UltraCode defaults (never_elevate_permissions always True)."""
    return {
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
    }


def normalize_ultracode_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize an UltraCode config dict, clamping numeric bounds and enforcing never_elevate_permissions=True."""
    cfg = default_ultracode_config()
    if not isinstance(raw, dict):
        return cfg
    cfg["enabled"] = _coerce_bool(raw.get("enabled"), False)
    cfg["auto_complexity_routing"] = _coerce_bool(raw.get("auto_complexity_routing"), True)
    mt_raw = str(raw.get("max_tier") or "T3").strip().upper()
    cfg["max_tier"] = mt_raw if mt_raw in VALID_ULTRACODE_TIERS else "T3"
    pt_raw = str(raw.get("pinned_tier") or "").strip().upper()
    cfg["pinned_tier"] = pt_raw if pt_raw in VALID_ULTRACODE_TIERS else ""
    cfg["context_pack_max_bytes"] = _clamp_int(raw.get("context_pack_max_bytes"), 8400, 2048, 8400)
    cfg["pre_inv_max_bytes"] = _clamp_int(raw.get("pre_inv_max_bytes"), 550, 256, 600)
    cfg["combined_pre_inv_max_bytes"] = _clamp_int(raw.get("combined_pre_inv_max_bytes"), 720, 400, 800)
    cfg["anti_thrash_enabled"] = _coerce_bool(raw.get("anti_thrash_enabled"), True)
    cfg["oscillation_window"] = _clamp_int(raw.get("oscillation_window"), 6, 4, 24)
    cfg["reread_thrash_threshold"] = _clamp_int(raw.get("reread_thrash_threshold"), 3, 2, 10)
    cfg["blind_spot_audit_enabled"] = _coerce_bool(raw.get("blind_spot_audit_enabled"), True)
    cfg["max_blind_spot_audits_per_turn"] = _clamp_int(raw.get("max_blind_spot_audits_per_turn"), 1, 0, 2)
    cfg["workstream_lock_enforcement"] = _coerce_bool(raw.get("workstream_lock_enforcement"), True)
    cfg["smart_subagent_routing"] = _coerce_bool(raw.get("smart_subagent_routing"), True)
    cfg["never_elevate_permissions"] = True  # Immutable SEC-12A invariant
    cfg["config_epoch"] = max(1, _clamp_int(raw.get("config_epoch"), 1, 1, 1_000_000_000))
    cfg["updated_at"] = max(0, _clamp_int(raw.get("updated_at"), 0, 0, 9_999_999_999))
    ub_raw = str(raw.get("updated_by") or "default").strip()
    ub_ascii = "".join(ch for ch in ub_raw if 32 <= ord(ch) <= 126)[:64]
    cfg["updated_by"] = ub_ascii or "default"
    return cfg


def load_ultracode_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Fast mtime-cached loader for the canonical 'ultracode' block in quota_guard_config.json."""
    cfg_p = resolve_admin_config_path(config_path)
    key = norm_path_key(cfg_p)
    try:
        st = os.stat(cfg_p)
        mtime_ns = int(st.st_mtime_ns)
        size = int(st.st_size)
    except OSError:
        return default_ultracode_config()

    with _ULTRACODE_CACHE_LOCK:
        cached = _ULTRACODE_CACHE.get(key)
        if cached is not None and cached[0] == mtime_ns and cached[1] == size:
            return dict(cached[2])

    try:
        raw_obj = json.loads(cfg_p.read_text(encoding="utf-8-sig"))
        uc_raw = raw_obj.get("ultracode") if isinstance(raw_obj, dict) else None
        normed = normalize_ultracode_config(uc_raw)
    except Exception:
        return default_ultracode_config()

    with _ULTRACODE_CACHE_LOCK:
        if len(_ULTRACODE_CACHE) > 32:
            _ULTRACODE_CACHE.clear()
        _ULTRACODE_CACHE[key] = (mtime_ns, size, dict(normed))
    return normed


def invalidate_ultracode_config_cache(config_path: str | Path | None = None) -> None:
    """Invalidate cached UltraCode config snapshot (for immediate visibility after writes)."""
    with _ULTRACODE_CACHE_LOCK:
        if config_path is None:
            _ULTRACODE_CACHE.clear()
        else:
            _ULTRACODE_CACHE.pop(norm_path_key(resolve_admin_config_path(config_path)), None)


def is_ultracode_enabled(config_path: str | Path | None = None) -> bool:
    """Return True iff canonical UltraCode is currently enabled in quota_guard_config.json."""
    return bool(load_ultracode_config(config_path).get("enabled", False))


DEFAULT_MAX_REPO_CACHES = 12
DEFAULT_MAX_CACHE_BYTES = 250 * 1024 * 1024  # 250 MiB

# Virtual Context Handles (@h:xx) & strict MCP UTF-8 transport cap.
# Safely under Antigravity's verified 10,240 B tool-output-max-bytes ceiling.
MAX_MCP_UTF8_BYTES = 9_600
DEFAULT_MAX_HANDLES = 200
DEFAULT_MAX_HANDLES_BYTES = 25 * 1024 * 1024  # 25 MiB
_HANDLE_AUTO_RE = re.compile(r"^@h:(\d+)$")

# Canonical source-tree-aware directory skip sets (shared across all walkers)
ALWAYS_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".gradle",
    ".venv", ".venv_ace", "venv", ".idea", ".vs", ".vscode", "ace_cache",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt",
    "coverage", "cmake-build-debug", "cmake-build-release", ".cache",
})
BUILD_ROOT_SKIP_DIRS: frozenset[str] = frozenset({
    "target", "build", "dist", "out", "bin", "obj", "run", "logs",
})
SOURCE_ANCESTOR_NAMES: frozenset[str] = frozenset({
    "src", "sources", "app", "pkg", "crates", "lib",
})

_FILE_ATTRIBUTE_REPARSE_POINT: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_WIN_RESERVED_STEMS: frozenset[str] = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

_TS_LOCK = threading.Lock()
_TS_LOADED = False
_TS_AVAILABLE = False
_TS_MOD: Any = None
_TS_SOURCE = "none"
_TS_LOAD_ERROR = ""
_TS_LANG_CACHE: dict[str, Any] = {}

_TS_GRAMMAR_SPECS: dict[str, tuple[str, str]] = {
    "java": ("tree_sitter_java", "language"),
    "python": ("tree_sitter_python", "language"),
    "c": ("tree_sitter_c", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
    "c_sharp": ("tree_sitter_c_sharp", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "javascript": ("tree_sitter_javascript", "language"),
    "glsl": ("tree_sitter_glsl", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
    "rust": ("tree_sitter_rust", "language"),
    "go": ("tree_sitter_go", "language"),
    "lua": ("tree_sitter_lua", "language"),
    "json": ("tree_sitter_json", "language"),
    "wgsl": ("tree_sitter_wgsl", "language"),
}

_HANDLES_SCHEMA_LOCK = threading.Lock()
_HANDLES_SCHEMA_READY: set[str] = set()
_HANDLES_SCHEMA_COLS: dict[str, set[str]] = {}


def norm_path_key(path: str | Path) -> str:
    """Canonical Windows case-folded path matching Win32 LCMapStringEx(INVARIANT, LOWERCASE)."""
    return os.path.normcase(os.path.abspath(os.fspath(path))).rstrip("\\/")


def should_skip_dir(dir_name: str, rel_parts_lower: tuple[str, ...] = ()) -> bool:
    """Return True if directory `dir_name` under ancestor parts `rel_parts_lower` should be skipped.

    Always skips VCS, dependency, IDE, and cache directories in ALWAYS_SKIP_DIRS.
    Skips build-root directories (target, build, dist, out, bin, obj, run, logs) ONLY when
    no ancestor in `rel_parts_lower` is in SOURCE_ANCESTOR_NAMES (src, sources, app, pkg, crates, lib).
    """
    low = str(dir_name or "").lower()
    if not low:
        return False
    if low in ALWAYS_SKIP_DIRS:
        return True
    if low in BUILD_ROOT_SKIP_DIRS:
        if not rel_parts_lower:
            return True
        return not any(str(p).lower() in SOURCE_ANCESTOR_NAMES for p in rel_parts_lower)
    return False


def is_reparse_or_link(path: str | Path) -> bool:
    """Fail-closed detection of symlinks, NTFS junctions, and Win32 reparse points.

    Returns False ONLY for non-existent paths (FileNotFoundError/NotADirectoryError) or
    verified normal files/directories. Fails closed (True) on PermissionError or any
    unexpected probe error on an existing path.
    """
    if not path:
        return False
    p_str = os.fspath(path)
    if not p_str:
        return False
    # Strip trailing slash (except drive root) so lstat inspects the link/junction itself on Windows.
    p_clean = p_str
    if len(p_clean) > 1 and p_clean[-1] in ("\\", "/"):
        stripped = p_clean.rstrip("\\/")
        if len(stripped) == 2 and stripped[1] == ":":
            p_clean = stripped + "\\"
        elif stripped:
            p_clean = stripped
    try:
        st = os.lstat(p_clean)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True

    if stat.S_ISLNK(st.st_mode):
        return True

    attrs = getattr(st, "st_file_attributes", None)
    if attrs is not None:
        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
            return True
    elif os.name == "nt":
        try:
            import ctypes
            w_attrs = ctypes.windll.kernel32.GetFileAttributesW(p_clean)
            if w_attrs == 0xFFFFFFFF:
                return True
            if w_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                return True
        except Exception:
            return True

    try:
        if os.path.islink(p_clean):
            return True
        isj = getattr(os.path, "isjunction", None)
        if callable(isj) and isj(p_clean):
            return True
    except OSError:
        return True
    return False


def has_unsafe_win_name_or_ads(rel_posix: str) -> bool:
    """Return True if `rel_posix` contains NTFS ADS (':'), control chars, traversal ('..'),
    trailing dots/spaces, or Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
    """
    if not isinstance(rel_posix, str) or not rel_posix:
        return True
    if any(ord(ch) < 32 for ch in rel_posix):
        return True
    if ":" in rel_posix:
        return True
    if rel_posix.lstrip().replace("\\", "/").startswith("//"):
        return True
    parts = [seg for seg in re.split(r"[\\/]+", rel_posix) if seg]
    if not parts or all(seg == "." for seg in parts):
        return True
    for seg in parts:
        if seg == ".":
            continue
        if seg == "..":
            return True
        if seg.endswith(".") or seg.endswith(" "):
            return True
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in _WIN_RESERVED_STEMS:
            return True
    return False


_TILDE_USER_RE = re.compile(r"^~[A-Za-z0-9_.-]+(?:[\\/]|$)")


def has_tilde_prefix(path_str: str) -> bool:
    """True if path_str is '~' or starts with '~/', '~\\', or '~<user>/' / '~<user>\\'."""
    if not isinstance(path_str, str):
        return False
    s = path_str.lstrip()
    if not s or s[0] != "~":
        return False
    if s == "~" or s.startswith(("~/", "~\\")):
        return True
    return bool(_TILDE_USER_RE.match(s))


def is_win_device_or_extended_path(path_str: str) -> bool:
    """True if path_str starts with '\\\\?\\', '\\\\.\\', '//?/', '//./'."""
    if not isinstance(path_str, str) or len(path_str) < 3:
        return False
    norm = path_str.lstrip().replace("\\", "/")
    return norm.startswith(("//?/", "//./")) or norm in ("//?", "//.")


def has_ntfs_ads(path_str: str) -> bool:
    """True if path_str contains an NTFS Alternate Data Stream colon (allowing only leading 'X:' drive)."""
    if not isinstance(path_str, str) or ":" not in path_str:
        return False
    rest = path_str
    if (
        len(rest) >= 2
        and rest[1] == ":"
        and rest[0].isascii()
        and rest[0].isalpha()
        and (len(rest) == 2 or rest[2] in ("\\", "/"))
    ):
        rest = rest[2:]
    return ":" in rest


def validate_safe_rel_or_abs_path(
    path_str: str,
    *,
    allow_abs: bool = True,
    reject_tilde: bool = True,
) -> tuple[bool, str]:
    """Fail-closed path validator rejecting control chars, NUL, tilde, NTFS ADS,
    Win32 device/extended prefixes, UNC/mixed-slash UNC, '..' traversal, trailing dot/space,
    and reserved Win32 names (CON/PRN/AUX/NUL/COM1-9/LPT1-9). Returns (True, '') or (False, reason).
    """
    if not isinstance(path_str, str) or not path_str.strip():
        return False, "empty_path"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path_str):
        return False, "control_char"
    stripped = path_str.lstrip()
    if is_win_device_or_extended_path(stripped):
        return False, "win_device_or_extended_path"
    if stripped.replace("\\", "/").startswith("//"):
        return False, "unc_path"
    if reject_tilde and has_tilde_prefix(stripped):
        return False, "tilde_prefix"
    if has_ntfs_ads(path_str):
        return False, "ntfs_ads"

    is_drive_abs = (
        len(stripped) >= 2
        and stripped[1] == ":"
        and stripped[0].isascii()
        and stripped[0].isalpha()
        and (len(stripped) == 2 or stripped[2] in ("\\", "/"))
    )
    is_abs = is_drive_abs or stripped.startswith(("/", "\\"))
    if is_abs and not allow_abs:
        return False, "absolute_path_forbidden"

    remainder = stripped[2:] if is_drive_abs else stripped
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
        if stem in _WIN_RESERVED_STEMS:
            return False, f"reserved_win_name:{stem}"
    return True, ""


def safe_abs_path_no_leading_dash(path_str: str | Path) -> str:
    """Resolve absolute path and guarantee it never begins with '-' (prevents CLI/ffmpeg flag injection)."""
    raw = os.fspath(path_str)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Empty path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("Path contains control characters")
    resolved = os.path.abspath(raw)
    if resolved.startswith("-"):
        resolved = f".{os.sep}{resolved}"
    return resolved


def _find_git_root_from_real(real_path: str) -> str | None:
    try:
        cur = Path(real_path)
        if cur.is_file():
            cur = cur.parent
        for _ in range(48):
            dot_git = cur / ".git"
            if dot_git.is_dir() or dot_git.is_file():
                return str(cur)
            parent = cur.parent
            if parent == cur:
                break
            cur = parent
    except OSError:
        pass
    return None


def find_git_root_fast(path: str | Path) -> str | None:
    """Pure-Python upward .git walk (<0.05 ms; handles both .git dir and worktree .git file)."""
    try:
        real_p = os.path.realpath(os.path.abspath(os.fspath(path)))
    except OSError:
        return None
    return _find_git_root_from_real(real_p)


def read_git_head_fast(repo_root: str | Path, *, short: bool = True) -> str:
    """Pure-Python (<0.1 ms) Git HEAD commit SHA reader (supports .git dir, worktree file, packed-refs)."""
    git_top = find_git_root_fast(repo_root)
    if not git_top:
        return ""
    dot_git = Path(git_top) / ".git"
    git_dir = dot_git
    try:
        if dot_git.is_file():
            raw = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if raw.lower().startswith("gitdir:"):
                gd = raw.split(":", 1)[1].strip()
                git_dir = (Path(git_top) / gd).resolve() if not os.path.isabs(gd) else Path(gd)
            else:
                return ""
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return ""

        search_dirs: list[Path] = [git_dir]
        cd_file = git_dir / "commondir"
        if cd_file.is_file():
            cd_rel = cd_file.read_text(encoding="utf-8", errors="replace").strip()
            if cd_rel:
                common_dir = (git_dir / cd_rel).resolve() if not os.path.isabs(cd_rel) else Path(cd_rel)
                if common_dir != git_dir:
                    search_dirs.append(common_dir)

        head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
        sha = ""
        for _ in range(4):
            if not head_txt:
                return ""
            if head_txt.lower().startswith("ref:"):
                ref_name = head_txt.split(":", 1)[1].strip()
                if not ref_name:
                    return ""
                next_txt = ""
                for sd in search_dirs:
                    ref_path = sd / ref_name
                    if ref_path.is_file():
                        next_txt = ref_path.read_text(encoding="utf-8", errors="replace").strip()
                        break
                if next_txt:
                    head_txt = next_txt
                    continue
                for sd in search_dirs:
                    pr = sd / "packed-refs"
                    if not pr.is_file():
                        continue
                    for ln in pr.read_text(encoding="utf-8", errors="replace").splitlines():
                        if not ln or ln[0] in ("#", "^"):
                            continue
                        parts = ln.split()
                        if len(parts) >= 2 and parts[1] == ref_name:
                            sha = parts[0].strip()
                            break
                    if sha:
                        break
                break
            sha = head_txt.split()[0]
            break

        if not sha or not _HEX_SHA_RE.match(sha):
            return ""
        return sha[:12].lower() if short else sha.lower()
    except OSError:
        return ""


def compute_repo_fingerprint(
    repo_root: str | Path,
    skip_fn: Callable[[str, tuple[str, ...]], bool] | None = should_skip_dir,
) -> tuple[str, list[tuple[str, int, int]]]:
    """Compute a deterministic file-level repo fingerprint via recursive os.scandir.

    Reads (rel_posix, st_mtime_ns, st_size) straight from DirEntry (WIN32_FIND_DATA on
    Windows NTFS — zero extra stat() syscalls, zero blind burst windows, instant invalidation
    on external in-place file edits). Skips symlinks, NTFS junctions, and Win32 reparse
    points, with cycle and depth protection.

    Returns (sha1_hex, [(rel_posix, st_mtime_ns, st_size), ...]) sorted by rel_posix.
    """
    root_str = os.path.abspath(os.fspath(repo_root))
    if not os.path.isdir(root_str):
        return hashlib.sha1(b"").hexdigest(), []

    files: list[tuple[str, int, int]] = []
    seen_dev_ino: set[tuple[int, int]] = set()
    try:
        rst = os.stat(root_str)
        if rst.st_ino and rst.st_dev:
            seen_dev_ino.add((rst.st_dev, rst.st_ino))
    except OSError:
        pass

    # Stack entries: (dir_abs_path, rel_prefix_posix, rel_parts_lower, depth)
    stack: list[tuple[str, str, tuple[str, ...], int]] = [(root_str, "", (), 0)]
    max_depth = 64

    while stack:
        cur_dir, rel_prefix, rel_parts_lower, depth = stack.pop()
        try:
            sc_it = os.scandir(cur_dir)
        except OSError:
            continue
        with sc_it:
            for ent in sc_it:
                name = ent.name
                try:
                    if ent.is_symlink():
                        continue
                    is_junc = getattr(ent, "is_junction", None)
                    if callable(is_junc) and is_junc():
                        continue
                    st = ent.stat(follow_symlinks=False)
                except OSError:
                    continue

                attrs = getattr(st, "st_file_attributes", 0)
                if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                    continue

                mode = st.st_mode
                if stat.S_ISLNK(mode):
                    continue

                if stat.S_ISDIR(mode):
                    if depth >= max_depth:
                        continue
                    if skip_fn is not None and skip_fn(name, rel_parts_lower):
                        continue
                    if st.st_ino and st.st_dev:
                        di = (st.st_dev, st.st_ino)
                        if di in seen_dev_ino:
                            continue
                        seen_dev_ino.add(di)
                    sub_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    stack.append((ent.path, sub_rel, rel_parts_lower + (name.lower(),), depth + 1))
                elif stat.S_ISREG(mode):
                    rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name
                    files.append((rel_posix, int(st.st_mtime_ns), int(st.st_size)))

    files.sort(key=lambda item: item[0])
    h = hashlib.sha1()
    for rel, mtime_ns, size in files:
        h.update(f"{rel}\x00{mtime_ns}\x00{size}\n".encode("utf-8", errors="replace"))
    return h.hexdigest(), files


def ace_repo_id(root: str | Path) -> tuple[str, str]:
    """Return (repo_id_hex16, canonical_repo_root) unified across ace_graph, ace_fts, ace_state, ace_branch."""
    raw_root = os.fspath(root)
    try:
        real_p = os.path.realpath(os.path.abspath(raw_root))
        if os.path.isfile(real_p):
            real_p = os.path.dirname(real_p)
    except OSError:
        real_p = os.path.abspath(raw_root)
    git_top = _find_git_root_from_real(real_p)
    anchor = git_top if git_top else real_p
    canon = os.path.normcase(os.path.abspath(anchor)).rstrip("\\/")
    key_str = canon.replace("\\", "/")
    rid = hashlib.sha256(key_str.encode("utf-8", errors="replace")).hexdigest()[:16]
    return rid, canon


def _is_subpath_norm(child_norm: str, parent_norm: str) -> bool:
    if not child_norm or not parent_norm:
        return False
    c = child_norm.rstrip("\\/")
    p = parent_norm.rstrip("\\/")
    if c == p:
        return True
    return c.startswith(p + os.sep) or c.startswith(p + "/")


_EPHEMERAL_ROOTS_LOCK = threading.Lock()
_EPHEMERAL_ROOTS_CACHE_KEY: tuple[str, str, str, str] | None = None
_EPHEMERAL_ROOTS_CACHE_VAL: frozenset[str] = frozenset()


def _get_ephemeral_roots_cached() -> frozenset[str]:
    global _EPHEMERAL_ROOTS_CACHE_KEY, _EPHEMERAL_ROOTS_CACHE_VAL
    key = (
        str(ACE_BRANCHES_DIR),
        str(os.environ.get("TEMP", "") or "").strip(),
        str(os.environ.get("TMP", "") or "").strip(),
        str(os.environ.get("TMPDIR", "") or "").strip(),
    )
    if _EPHEMERAL_ROOTS_CACHE_KEY == key and _EPHEMERAL_ROOTS_CACHE_VAL:
        return _EPHEMERAL_ROOTS_CACHE_VAL
    with _EPHEMERAL_ROOTS_LOCK:
        if _EPHEMERAL_ROOTS_CACHE_KEY == key and _EPHEMERAL_ROOTS_CACHE_VAL:
            return _EPHEMERAL_ROOTS_CACHE_VAL
        ephemeral_roots: set[str] = set()
        raw_roots: list[str] = [key[0]]
        try:
            raw_roots.append(tempfile.gettempdir())
        except Exception:
            pass
        for val in key[1:]:
            if val:
                raw_roots.append(val)
        for rt in raw_roots:
            ephemeral_roots.add(norm_path_key(rt))
            try:
                ephemeral_roots.add(norm_path_key(os.path.realpath(os.path.abspath(rt))))
            except OSError:
                pass
        _EPHEMERAL_ROOTS_CACHE_KEY = key
        _EPHEMERAL_ROOTS_CACHE_VAL = frozenset(ephemeral_roots)
        return _EPHEMERAL_ROOTS_CACHE_VAL


def is_ephemeral_repo_path(repo_root: str | Path) -> bool:
    """Return True if `repo_root` lies inside temp or ace_branches and must never be pinned."""
    if not repo_root:
        return True
    raw_str = os.fspath(repo_root)
    cand_norms: set[str] = {norm_path_key(raw_str)}
    try:
        cand_norms.add(norm_path_key(os.path.realpath(os.path.abspath(raw_str))))
    except OSError:
        pass

    for cn in cand_norms:
        parts = [seg for seg in re.split(r"[\\/]+", cn) if seg]
        if "ace_branches" in parts:
            return True

    ephemeral_roots = _get_ephemeral_roots_cached()
    for cn in cand_norms:
        for er in ephemeral_roots:
            if _is_subpath_norm(cn, er):
                return True
    return False


def _close_slot_value(value: Any) -> None:
    """Best-effort close of SQLite/cache handles held in a HotRepoCacheRegistry slot."""
    if value is None:
        return
    for method_name in ("close", "close_all", "shutdown"):
        fn = getattr(value, method_name, None)
        if callable(fn):
            try:
                fn()
            except Exception:
                pass
            return


class _HotRepoEntry:
    __slots__ = ("slots", "last_used")

    def __init__(self, now: float) -> None:
        self.slots: dict[str, Any] = {}
        self.last_used: float = now


def _atexit_close_hot_registry(reg_ref: "weakref.ReferenceType[HotRepoCacheRegistry]") -> None:
    reg = reg_ref()
    if reg is not None:
        try:
            reg.close_all()
        except Exception:
            pass


class HotRepoCacheRegistry:
    """Thread-safe bounded LRU holding warm per-repo cache handles with an idle TTL reaper.

    Handle-safety invariants:
      - Anchors repository keys via `ace_repo_id()` (Git-root unified across subdirs).
      - Never pins ephemeral temp or branch directories (`tempfile.gettempdir()`, `ace_branches`),
        preventing Windows `WinError 32` sharing violations on `shutil.rmtree`.
      - Ref-counted `checkout(repo_root, slot)` defers closing evicted/expired/replaced handles
        until active checkouts drop to zero (`0` cross-thread `sqlite3_close()` SIGSEGV).
      - Closes evicted/expired/replaced/invalidated handles strictly OUTSIDE the registry lock.
      - Lazy background daemon reaper automatically evicts & closes entries idle > `idle_ttl_sec`.
      - Automatic `atexit` cleanup registered via weakref.
    """

    def __init__(
        self,
        max_repos: int = 8,
        idle_ttl_sec: float = 180.0,
        *,
        allow_ephemeral: bool = False,
        register_atexit: bool = True,
    ) -> None:
        self.max_repos = max(1, int(max_repos))
        self.idle_ttl_sec = max(0.01, float(idle_ttl_sec))
        self.allow_ephemeral = bool(allow_ephemeral)
        self._lock = threading.RLock()
        self._entries: collections.OrderedDict[str, _HotRepoEntry] = collections.OrderedDict()
        self._raw_to_rk: dict[str, str] = {}
        self._slot_locks: dict[tuple[str, str], threading.RLock] = {}
        self._in_use: dict[int, int] = {}
        self._deferred_close: dict[int, Any] = {}
        self._stop_ev = threading.Event()
        self._reaper_thread: threading.Thread | None = None
        self._evictions = 0
        self._reaped = 0
        self._ephemeral_skips = 0
        if register_atexit:
            atexit.register(_atexit_close_hot_registry, weakref.ref(self))

    @staticmethod
    def _repo_key(repo_root: str | Path) -> str:
        raw = os.fspath(repo_root)
        try:
            _rid, canon = ace_repo_id(raw)
            if canon:
                return canon
        except OSError:
            pass
        try:
            return norm_path_key(os.path.realpath(os.path.abspath(raw)))
        except OSError:
            return norm_path_key(raw)

    def _should_skip_pin(self, repo_root: str | Path) -> bool:
        if self.allow_ephemeral:
            return False
        return is_ephemeral_repo_path(repo_root)

    def _record_raw_key_locked(self, raw_norm: str, rk: str) -> None:
        if not raw_norm:
            return
        if len(self._raw_to_rk) > self.max_repos * 32:
            self._raw_to_rk = {k: v for k, v in self._raw_to_rk.items() if v in self._entries}
        self._raw_to_rk[raw_norm] = rk
        self._raw_to_rk[rk] = rk

    def _purge_raw_keys_locked(self, rk: str) -> None:
        if not self._raw_to_rk:
            return
        stale = [k for k, v in self._raw_to_rk.items() if v == rk]
        for k in stale:
            self._raw_to_rk.pop(k, None)

    def _resolve_pinned_key(self, repo_root: str | Path) -> tuple[str, str, bool]:
        """Return (raw_norm, rk, skip_pin). Uses 0-syscall cache when `repo_root` is already pinned."""
        raw_norm = norm_path_key(repo_root)
        with self._lock:
            cached_rk = self._raw_to_rk.get(raw_norm)
            if cached_rk is not None and cached_rk in self._entries:
                return raw_norm, cached_rk, False
        if self._should_skip_pin(repo_root):
            return raw_norm, "", True
        return raw_norm, self._repo_key(repo_root), False

    def _ensure_reaper_started(self) -> None:
        # Caller holds self._lock
        if self._reaper_thread is not None and self._reaper_thread.is_alive():
            return
        self._stop_ev.clear()
        t = threading.Thread(
            target=self._reaper_loop,
            name="ace-hot-repo-reaper",
            daemon=True,
        )
        self._reaper_thread = t
        t.start()

    def _reaper_loop(self) -> None:
        poll_sec = min(15.0, max(0.02, self.idle_ttl_sec * 0.5))
        while not self._stop_ev.wait(poll_sec):
            try:
                self.reap_idle()
            except Exception:
                pass

    def _get_slot_lock(self, repo_key: str, slot: str) -> threading.RLock:
        sk = (repo_key, slot)
        with self._lock:
            lk = self._slot_locks.get(sk)
            if lk is None:
                if len(self._slot_locks) > self.max_repos * 16:
                    stale_keys = [k for k in self._slot_locks if k[0] not in self._entries]
                    for k in stale_keys:
                        self._slot_locks.pop(k, None)
                lk = threading.RLock()
                self._slot_locks[sk] = lk
            return lk

    def _schedule_close_locked(self, objs: Iterable[Any], ready_to_close: list[Any]) -> None:
        """Caller holds self._lock. Defer closing objects that have active checkout() holders."""
        for obj in objs:
            if obj is None:
                continue
            oid = id(obj)
            if self._in_use.get(oid, 0) > 0:
                self._deferred_close[oid] = obj
            else:
                self._deferred_close.pop(oid, None)
                ready_to_close.append(obj)

    def _pop_expired_locked(self, repo_key: str, now: float, to_close: list[Any]) -> bool:
        entry = self._entries.get(repo_key)
        if entry is not None and (now - entry.last_used) > self.idle_ttl_sec:
            self._entries.pop(repo_key, None)
            self._purge_raw_keys_locked(repo_key)
            self._schedule_close_locked(entry.slots.values(), to_close)
            self._reaped += 1
            return True
        return False

    def _evict_overflow_locked(self, to_close: list[Any]) -> None:
        while len(self._entries) > self.max_repos:
            old_k, old_entry = self._entries.popitem(last=False)
            self._purge_raw_keys_locked(old_k)
            self._schedule_close_locked(old_entry.slots.values(), to_close)
            self._evictions += 1

    def get(self, repo_root: str | Path, slot: str, default: Any = None) -> Any:
        """Return cached value for (repo_root, slot) if pinned and within TTL, else `default`."""
        raw_norm, rk, skip_pin = self._resolve_pinned_key(repo_root)
        if skip_pin:
            return default
        to_close: list[Any] = []
        now = time.monotonic()
        val = default
        with self._lock:
            if not self._pop_expired_locked(rk, now, to_close):
                entry = self._entries.get(rk)
                if entry is not None:
                    entry.last_used = now
                    self._entries.move_to_end(rk)
                    self._record_raw_key_locked(raw_norm, rk)
                    if slot in entry.slots:
                        val = entry.slots[slot]
        for obj in to_close:
            _close_slot_value(obj)
        return val

    @contextlib.contextmanager
    def checkout(self, repo_root: str | Path, slot: str) -> Iterator[Any]:
        """Pin slot value against cross-thread close() during active query; defers close until refcount == 0."""
        raw_norm, rk, skip_pin = self._resolve_pinned_key(repo_root)
        if skip_pin:
            yield None
            return
        to_close: list[Any] = []
        now = time.monotonic()
        val: Any = None
        oid: int | None = None
        with self._lock:
            if not self._pop_expired_locked(rk, now, to_close):
                entry = self._entries.get(rk)
                if entry is not None:
                    entry.last_used = now
                    self._entries.move_to_end(rk)
                    self._record_raw_key_locked(raw_norm, rk)
                    if slot in entry.slots:
                        val = entry.slots[slot]
                        if val is not None:
                            oid = id(val)
                            self._in_use[oid] = self._in_use.get(oid, 0) + 1
        for obj in to_close:
            _close_slot_value(obj)
        try:
            yield val
        finally:
            if oid is not None:
                deferred_obj: Any = None
                with self._lock:
                    cnt = self._in_use.get(oid, 0) - 1
                    if cnt > 0:
                        self._in_use[oid] = cnt
                    else:
                        self._in_use.pop(oid, None)
                        deferred_obj = self._deferred_close.pop(oid, None)
                if deferred_obj is not None:
                    _close_slot_value(deferred_obj)

    def set(self, repo_root: str | Path, slot: str, value: Any) -> bool:
        """Pin `value` under (repo_root, slot). Returns False without pinning for ephemeral paths."""
        raw_norm, rk, skip_pin = self._resolve_pinned_key(repo_root)
        if skip_pin:
            with self._lock:
                self._ephemeral_skips += 1
            return False
        to_close: list[Any] = []
        now = time.monotonic()
        with self._lock:
            self._pop_expired_locked(rk, now, to_close)
            entry = self._entries.get(rk)
            if entry is None:
                entry = _HotRepoEntry(now)
                self._entries[rk] = entry
            else:
                entry.last_used = now
                self._entries.move_to_end(rk)
                old_val = entry.slots.get(slot)
                if old_val is not None and old_val is not value:
                    self._schedule_close_locked((old_val,), to_close)
            if value is not None:
                self._deferred_close.pop(id(value), None)
            entry.slots[slot] = value
            self._record_raw_key_locked(raw_norm, rk)
            self._evict_overflow_locked(to_close)
            self._ensure_reaper_started()
        for obj in to_close:
            _close_slot_value(obj)
        return True

    def get_or_create(self, repo_root: str | Path, slot: str, factory: Callable[[], Any]) -> Any:
        """Return pinned slot value or construct via `factory()`.

        For ephemeral temp/branch paths, calls `factory()` and returns the result WITHOUT
        pinning it in the registry so callers/GC release OS handles immediately.
        """
        raw_norm, rk, skip_pin = self._resolve_pinned_key(repo_root)
        if skip_pin:
            with self._lock:
                self._ephemeral_skips += 1
            return factory()

        to_close: list[Any] = []
        now = time.monotonic()
        with self._lock:
            if not self._pop_expired_locked(rk, now, to_close):
                entry = self._entries.get(rk)
                if entry is not None and slot in entry.slots:
                    entry.last_used = now
                    self._entries.move_to_end(rk)
                    self._record_raw_key_locked(raw_norm, rk)
                    return entry.slots[slot]
        for obj in to_close:
            _close_slot_value(obj)
        to_close.clear()

        slot_lock = self._get_slot_lock(rk, slot)
        with slot_lock:
            now = time.monotonic()
            with self._lock:
                if not self._pop_expired_locked(rk, now, to_close):
                    entry = self._entries.get(rk)
                    if entry is not None and slot in entry.slots:
                        entry.last_used = now
                        self._entries.move_to_end(rk)
                        self._record_raw_key_locked(raw_norm, rk)
                        return entry.slots[slot]
            for obj in to_close:
                _close_slot_value(obj)
            to_close.clear()

            created = factory()

            now = time.monotonic()
            with self._lock:
                self._pop_expired_locked(rk, now, to_close)
                entry = self._entries.get(rk)
                if entry is None:
                    entry = _HotRepoEntry(now)
                    self._entries[rk] = entry
                else:
                    entry.last_used = now
                    self._entries.move_to_end(rk)
                    old_val = entry.slots.get(slot)
                    if old_val is not None and old_val is not created:
                        self._schedule_close_locked((old_val,), to_close)
                if created is not None:
                    self._deferred_close.pop(id(created), None)
                entry.slots[slot] = created
                self._record_raw_key_locked(raw_norm, rk)
                self._evict_overflow_locked(to_close)
                self._ensure_reaper_started()
            for obj in to_close:
                _close_slot_value(obj)
            return created

    def invalidate(self, repo_root: str | Path | None = None, slot: str | None = None) -> int:
        """Evict and close cached slots for `repo_root` (or all repos if None)."""
        to_close: list[Any] = []
        removed = 0
        with self._lock:
            if repo_root is None:
                if slot is None:
                    removed = len(self._entries)
                    for entry in self._entries.values():
                        self._schedule_close_locked(entry.slots.values(), to_close)
                    self._entries.clear()
                    self._raw_to_rk.clear()
                else:
                    for rk in list(self._entries.keys()):
                        entry = self._entries.get(rk)
                        if entry is not None and slot in entry.slots:
                            self._schedule_close_locked((entry.slots.pop(slot),), to_close)
                            removed += 1
                            if not entry.slots:
                                self._entries.pop(rk, None)
                                self._purge_raw_keys_locked(rk)
            else:
                raw_norm = norm_path_key(repo_root)
                rk = self._raw_to_rk.get(raw_norm) or self._repo_key(repo_root)
                entry = self._entries.get(rk)
                if entry is not None:
                    if slot is None:
                        self._entries.pop(rk, None)
                        self._purge_raw_keys_locked(rk)
                        self._schedule_close_locked(entry.slots.values(), to_close)
                        removed = 1
                    elif slot in entry.slots:
                        self._schedule_close_locked((entry.slots.pop(slot),), to_close)
                        removed = 1
                        if not entry.slots:
                            self._entries.pop(rk, None)
                            self._purge_raw_keys_locked(rk)
        for obj in to_close:
            _close_slot_value(obj)
        return removed

    def reap_idle(self, now: float | None = None) -> int:
        """Evict and close all repos idle longer than `idle_ttl_sec`. Returns evicted repo count."""
        now_t = time.monotonic() if now is None else float(now)
        to_close: list[Any] = []
        evicted_keys: list[str] = []
        with self._lock:
            for rk, entry in list(self._entries.items()):
                if (now_t - entry.last_used) > self.idle_ttl_sec:
                    evicted_keys.append(rk)
            for rk in evicted_keys:
                entry = self._entries.pop(rk, None)
                if entry is not None:
                    self._purge_raw_keys_locked(rk)
                    self._schedule_close_locked(entry.slots.values(), to_close)
                    self._reaped += 1
        for obj in to_close:
            _close_slot_value(obj)
        return len(evicted_keys)

    def close_all(self) -> int:
        """Stop the idle reaper and close all pinned handles across every repo."""
        self._stop_ev.set()
        t = self._reaper_thread
        if t is not None and t.is_alive() and threading.current_thread() is not t:
            t.join(timeout=2.0)
        to_close: list[Any] = []
        with self._lock:
            closed_repos = len(self._entries)
            for entry in self._entries.values():
                self._schedule_close_locked(entry.slots.values(), to_close)
            self._entries.clear()
            self._raw_to_rk.clear()
            self._slot_locks.clear()
            for oid in list(self._deferred_close.keys()):
                if self._in_use.get(oid, 0) <= 0:
                    obj = self._deferred_close.pop(oid, None)
                    if obj is not None:
                        to_close.append(obj)
        for obj in to_close:
            _close_slot_value(obj)
        return closed_repos

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total_slots = sum(len(e.slots) for e in self._entries.values())
            return {
                "repos": len(self._entries),
                "slots": total_slots,
                "max_repos": self.max_repos,
                "idle_ttl_sec": self.idle_ttl_sec,
                "evictions": self._evictions,
                "reaped": self._reaped,
                "ephemeral_skips": self._ephemeral_skips,
                "in_use": len(self._in_use),
                "deferred_close": len(self._deferred_close),
            }


_HOT_REPO_REG_LOCK = threading.Lock()
_HOT_REPO_REGISTRY: HotRepoCacheRegistry | None = None


def get_hot_repo_registry() -> HotRepoCacheRegistry:
    """Return process-singleton HotRepoCacheRegistry (max_repos=8, idle_ttl_sec=180.0)."""
    global _HOT_REPO_REGISTRY
    with _HOT_REPO_REG_LOCK:
        if _HOT_REPO_REGISTRY is None:
            _HOT_REPO_REGISTRY = HotRepoCacheRegistry(max_repos=8, idle_ttl_sec=180.0)
        return _HOT_REPO_REGISTRY


# ---------------------------------------------------------------------------
# Win32 ReadDirectoryChangesW Repo Watcher & Fast Repo Fingerprint
# ---------------------------------------------------------------------------
_WIN32_FILE_LIST_DIRECTORY = 0x0001
_WIN32_FILE_SHARE_ALL = 0x00000007
_WIN32_OPEN_EXISTING = 3
_WIN32_DIR_FLAGS = 0x42000000  # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED
_WIN32_NOTIFY_FILTER = 0x0000005B  # FILE_NAME | DIR_NAME | SIZE | LAST_WRITE | CREATION
_WIN32_INFINITE = 0xFFFFFFFF
_WIN32_WAIT_OBJECT_0 = 0x00000000
_WIN32_ERROR_OPERATION_ABORTED = 995
_WIN32_ERROR_NOTIFY_ENUM_DIR = 1022
_WIN32_ERROR_NOT_FOUND = 1168
_WIN32_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_WIN32_K32_LOCK = threading.Lock()
_WIN32_K32: Any = None
_WIN32_K32_INIT_DONE = False

if os.name == "nt":
    class _Win32Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]
else:
    _Win32Overlapped = None  # type: ignore[assignment,misc]


def _get_win32_k32() -> Any:
    """Lazily load private kernel32.dll handle with explicit 64-bit Win32 signatures."""
    global _WIN32_K32, _WIN32_K32_INIT_DONE
    if _WIN32_K32_INIT_DONE:
        return _WIN32_K32
    with _WIN32_K32_LOCK:
        if _WIN32_K32_INIT_DONE:
            return _WIN32_K32
        if os.name != "nt" or wintypes is None:
            _WIN32_K32 = None
            _WIN32_K32_INIT_DONE = True
            return None
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateFileW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.LPVOID,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ]
            k32.CreateFileW.restype = wintypes.HANDLE

            k32.CreateEventW.argtypes = [
                wintypes.LPVOID,
                wintypes.BOOL,
                wintypes.BOOL,
                wintypes.LPCWSTR,
            ]
            k32.CreateEventW.restype = wintypes.HANDLE

            k32.SetEvent.argtypes = [wintypes.HANDLE]
            k32.SetEvent.restype = wintypes.BOOL

            k32.ResetEvent.argtypes = [wintypes.HANDLE]
            k32.ResetEvent.restype = wintypes.BOOL

            k32.ReadDirectoryChangesW.argtypes = [
                wintypes.HANDLE,
                wintypes.LPVOID,
                wintypes.DWORD,
                wintypes.BOOL,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                wintypes.LPVOID,
                wintypes.LPVOID,
            ]
            k32.ReadDirectoryChangesW.restype = wintypes.BOOL

            k32.WaitForMultipleObjects.argtypes = [
                wintypes.DWORD,
                ctypes.POINTER(wintypes.HANDLE),
                wintypes.BOOL,
                wintypes.DWORD,
            ]
            k32.WaitForMultipleObjects.restype = wintypes.DWORD

            k32.CancelIoEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
            k32.CancelIoEx.restype = wintypes.BOOL

            k32.GetOverlappedResult.argtypes = [
                wintypes.HANDLE,
                wintypes.LPVOID,
                ctypes.POINTER(wintypes.DWORD),
                wintypes.BOOL,
            ]
            k32.GetOverlappedResult.restype = wintypes.BOOL

            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            _WIN32_K32 = k32
        except Exception:
            _WIN32_K32 = None
        _WIN32_K32_INIT_DONE = True
        return _WIN32_K32


_ACTIVE_WATCHERS_LOCK = threading.Lock()
_ACTIVE_WATCHERS: "weakref.WeakSet[Win32RepoWatcher]" = weakref.WeakSet()


def _atexit_close_active_watchers() -> None:
    with _ACTIVE_WATCHERS_LOCK:
        watchers = list(_ACTIVE_WATCHERS)
    for w in watchers:
        try:
            w.close()
        except Exception:
            pass


atexit.register(_atexit_close_active_watchers)


def _normalize_watch_rel(raw_rel: str, repo_root: str = "") -> str:
    s = str(raw_rel or "").strip()
    if not s:
        return ""
    if repo_root and os.path.isabs(s):
        try:
            s = os.path.relpath(s, repo_root)
        except ValueError:
            pass
    s = s.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    s = s.strip("/")
    if s in ("", ".") or s.startswith("../"):
        return ""
    return s


@dataclass(frozen=True)
class WatchDelta:
    watch_active: bool
    clean: bool
    needs_full_rescan: bool
    gen: int
    git_head_gen: int
    dirty_rels: tuple[str, ...]


class Win32RepoWatcher:
    """Zero-dependency ctypes kernel32 ReadDirectoryChangesW overlapped watcher.

    Invariants:
      - Zero startup race: `start()` waits until the first ReadDirectoryChangesW call is armed.
      - Zero WinError 32: `close()` signals h_stop -> CancelIoEx -> GetOverlappedResult(..., True)
        -> thread join -> CloseHandle(hdir, h_io, h_stop) in < 5 ms.
      - Never watches ephemeral/temp/branch paths unless explicit `allow_ephemeral=True`.
      - Canonical filtering: `.git/` reacts ONLY to HEAD/packed-refs/refs/heads/*/refs/tags/*
        (bumps `git_head_gen`); ignored build/VCS dirs via `should_skip_dir` do not bump `gen`.
      - Overflow & dir-rename fallback sets `_overflow_gen = _gen` -> `needs_full_rescan=True`.
    """

    def __init__(
        self,
        repo_root: str | Path,
        *,
        allow_ephemeral: bool = False,
        buffer_size: int = 65536,
    ) -> None:
        self._repo_root = os.path.abspath(os.fspath(repo_root))
        self._allow_ephemeral = bool(allow_ephemeral)
        self._buf_size = max(256, min(65536, int(buffer_size)))
        self._lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._handle_lock = threading.Lock()
        self._ready_ev = threading.Event()
        self._active = False
        self._closed = False
        self._stop_requested = False
        self._gen = 0
        self._git_head_gen = 0
        self._overflow_gen = 0
        self._overflow_count = 0
        self._ring_evicted_gen = 0
        self._ring: collections.deque[tuple[int, str]] = collections.deque(maxlen=4096)
        self._known_dirs: set[str] = set()
        self._hdir: Any = None
        self._h_io: Any = None
        self._h_stop: Any = None
        self._buf: Any = None
        self._ov: Any = None
        self._thread: threading.Thread | None = None
        self._last_error: int = 0
        with _ACTIVE_WATCHERS_LOCK:
            _ACTIVE_WATCHERS.add(self)

    @property
    def repo_root(self) -> str:
        return self._repo_root

    @property
    def watch_active(self) -> bool:
        with self._lock:
            return bool(self._active)

    def _close_dir_handle_locked(self) -> None:
        k32 = _get_win32_k32()
        with self._handle_lock:
            hd = self._hdir
            self._hdir = None
        if hd is not None and hd != _WIN32_INVALID_HANDLE_VALUE and k32 is not None:
            try:
                k32.CloseHandle(hd)
            except Exception:
                pass

    def _close_all_handles_locked(self) -> None:
        k32 = _get_win32_k32()
        with self._handle_lock:
            hd = self._hdir
            h_io = self._h_io
            h_stop = self._h_stop
            self._hdir = None
            self._h_io = None
            self._h_stop = None
        if k32 is None:
            return
        for h in (hd, h_io, h_stop):
            if h is not None and h != 0 and h != _WIN32_INVALID_HANDLE_VALUE:
                try:
                    k32.CloseHandle(h)
                except Exception:
                    pass

    def start(self, wait_ready_sec: float = 0.2) -> bool:
        """Open directory handle and arm ReadDirectoryChangesW; waits until armed."""
        with self._lifecycle_lock:
            if self._closed:
                return False
            with self._lock:
                if self._active:
                    return True
            if os.name != "nt" or _Win32Overlapped is None:
                return False
            if not self._allow_ephemeral and is_ephemeral_repo_path(self._repo_root):
                return False
            if not os.path.isdir(self._repo_root):
                return False
            k32 = _get_win32_k32()
            if k32 is None:
                return False

            open_path = self._repo_root
            if len(open_path) >= 240 and not open_path.startswith("\\\\?\\"):
                open_path = "\\\\?\\" + open_path

            hdir = k32.CreateFileW(
                open_path,
                _WIN32_FILE_LIST_DIRECTORY,
                _WIN32_FILE_SHARE_ALL,
                None,
                _WIN32_OPEN_EXISTING,
                _WIN32_DIR_FLAGS,
                None,
            )
            if not hdir or hdir == _WIN32_INVALID_HANDLE_VALUE:
                self._last_error = ctypes.get_last_error()
                return False

            h_io = k32.CreateEventW(None, True, False, None)
            h_stop = k32.CreateEventW(None, True, False, None)
            if not h_io or not h_stop:
                self._last_error = ctypes.get_last_error()
                with self._handle_lock:
                    self._hdir = hdir
                    self._h_io = h_io or None
                    self._h_stop = h_stop or None
                self._close_all_handles_locked()
                return False

            with self._handle_lock:
                self._hdir = hdir
                self._h_io = h_io
                self._h_stop = h_stop
            self._buf = ctypes.create_string_buffer(self._buf_size)
            self._ov = _Win32Overlapped()
            self._ov.hEvent = h_io
            self._stop_requested = False
            self._ready_ev.clear()

            th = threading.Thread(
                target=self._watch_loop,
                name=f"ace-win32-watch-{os.path.basename(self._repo_root)[:16]}",
                daemon=True,
            )
            self._thread = th
            th.start()

        self._ready_ev.wait(timeout=max(0.01, float(wait_ready_sec)))
        with self._lock:
            active = bool(self._active)
        if not active:
            self.close()
            return False
        return True

    def _record_overflow(self) -> None:
        with self._lock:
            self._gen += 1
            self._overflow_gen = self._gen
            self._overflow_count += 1

    def _handle_fs_events(self, raw_events: list[tuple[int, str]]) -> None:
        if not raw_events:
            return
        n = len(raw_events)
        head_bumped = False
        dir_overflow = False
        valid_rels: list[str] = []

        # Pre-normalize for lookahead rename pairing
        norm_events: list[tuple[int, str, list[str]]] = []
        for action, raw_rel in raw_events:
            rel = _normalize_watch_rel(raw_rel)
            if not rel:
                continue
            parts = [p for p in rel.split("/") if p]
            if not parts:
                continue
            norm_events.append((action, rel, parts))

        m = len(norm_events)
        for idx, (action, rel, parts) in enumerate(norm_events):
            if parts[0].lower() == ".git":
                low = rel.lower()
                if not low.endswith(".lock") and (
                    low == ".git/head"
                    or low == ".git/packed-refs"
                    or low.startswith(".git/refs/heads/")
                    or low.startswith(".git/refs/tags/")
                ):
                    head_bumped = True
                continue

            rel_parts_lower: tuple[str, ...] = ()
            skipped = False
            for seg in parts[:-1]:
                if should_skip_dir(seg, rel_parts_lower):
                    skipped = True
                    break
                rel_parts_lower = rel_parts_lower + (seg.lower(),)
            if skipped:
                continue

            last_seg = parts[-1]
            full_p = os.path.join(self._repo_root, *parts)
            if should_skip_dir(last_seg, rel_parts_lower):
                if not os.path.isfile(full_p):
                    continue

            # Track ancestor directories so future deletes/renames of dotted dirs trigger fallback
            if len(parts) > 1 and len(self._known_dirs) < 4096:
                acc = parts[0].lower()
                self._known_dirs.add(acc)
                for seg in parts[1:-1]:
                    acc = f"{acc}/{seg.lower()}"
                    self._known_dirs.add(acc)

            rel_low = rel.lower()

            if action == 3:  # FILE_ACTION_MODIFIED
                if os.path.isdir(full_p):
                    if len(self._known_dirs) < 4096:
                        self._known_dirs.add(rel_low)
                    continue
                valid_rels.append(rel)
                continue

            if action == 1:  # FILE_ACTION_ADDED
                if os.path.isdir(full_p):
                    if len(self._known_dirs) < 4096:
                        self._known_dirs.add(rel_low)
                    continue
                valid_rels.append(rel)
                continue

            if action in (2, 4, 5):  # REMOVED, RENAMED_OLD_NAME, RENAMED_NEW_NAME
                is_dir_evt = False
                if action == 5:
                    if os.path.isdir(full_p):
                        is_dir_evt = True
                        if len(self._known_dirs) < 4096:
                            self._known_dirs.add(rel_low)
                    elif os.path.isfile(full_p):
                        is_dir_evt = False
                    elif rel_low in self._known_dirs or "." not in last_seg:
                        is_dir_evt = True
                elif action == 4:
                    paired_new_is_file = False
                    paired_new_is_dir = False
                    if idx + 1 < m and norm_events[idx + 1][0] == 5:
                        next_parts = norm_events[idx + 1][2]
                        next_full = os.path.join(self._repo_root, *next_parts)
                        if os.path.isfile(next_full):
                            paired_new_is_file = True
                        elif os.path.isdir(next_full):
                            paired_new_is_dir = True
                    if paired_new_is_dir:
                        is_dir_evt = True
                    elif paired_new_is_file:
                        is_dir_evt = False
                    elif rel_low in self._known_dirs or "." not in last_seg:
                        is_dir_evt = True
                    self._known_dirs.discard(rel_low)
                else:  # action == 2 (REMOVED)
                    if rel_low in self._known_dirs or "." not in last_seg:
                        is_dir_evt = True
                    self._known_dirs.discard(rel_low)

                if is_dir_evt:
                    dir_overflow = True
                else:
                    valid_rels.append(rel)
                continue

            valid_rels.append(rel)

        if not head_bumped and not dir_overflow and not valid_rels:
            return

        with self._lock:
            if head_bumped:
                self._git_head_gen += 1
            if dir_overflow:
                self._gen += 1
                self._overflow_gen = self._gen
                self._overflow_count += 1
            for rel in valid_rels:
                self._gen += 1
                if self._ring.maxlen is not None and len(self._ring) >= self._ring.maxlen:
                    ev_gen, _ = self._ring.popleft()
                    if ev_gen > self._ring_evicted_gen:
                        self._ring_evicted_gen = ev_gen
                self._ring.append((self._gen, rel))

    def _watch_loop(self) -> None:
        k32 = _get_win32_k32()
        with self._handle_lock:
            hdir = self._hdir
            h_io = self._h_io
            h_stop = self._h_stop
        buf = self._buf
        ov = self._ov
        if k32 is None or hdir is None or h_io is None or h_stop is None or buf is None or ov is None:
            self._ready_ev.set()
            return

        handles = (wintypes.HANDLE * 2)(h_io, h_stop)
        first_arm = True
        try:
            while not self._stop_requested:
                k32.ResetEvent(h_io)
                ov.Internal = 0
                ov.InternalHigh = 0
                ov.Offset = 0
                ov.OffsetHigh = 0
                ov.hEvent = h_io

                ok = k32.ReadDirectoryChangesW(
                    hdir,
                    buf,
                    self._buf_size,
                    True,
                    _WIN32_NOTIFY_FILTER,
                    None,
                    ctypes.byref(ov),
                    None,
                )
                if not ok:
                    err = ctypes.get_last_error()
                    self._last_error = err
                    if err == _WIN32_ERROR_NOTIFY_ENUM_DIR and not first_arm:
                        self._record_overflow()
                        continue
                    with self._lock:
                        self._active = False
                    if first_arm:
                        self._ready_ev.set()
                        first_arm = False
                    break

                if first_arm:
                    with self._lock:
                        self._active = True
                        if self._gen == 0:
                            self._gen = 1
                    self._ready_ev.set()
                    first_arm = False

                wait_rc = k32.WaitForMultipleObjects(2, handles, False, _WIN32_INFINITE)
                if wait_rc == (_WIN32_WAIT_OBJECT_0 + 1):
                    # h_stop signaled: cancel pending overlapped I/O and wait until kernel releases buf/ov
                    cancel_ok = k32.CancelIoEx(hdir, ctypes.byref(ov))
                    cancel_err = 0 if cancel_ok else ctypes.get_last_error()
                    br = wintypes.DWORD(0)
                    wait_flag = bool(cancel_ok or cancel_err == _WIN32_ERROR_NOT_FOUND)
                    k32.GetOverlappedResult(hdir, ctypes.byref(ov), ctypes.byref(br), wait_flag)
                    break

                if wait_rc == _WIN32_WAIT_OBJECT_0:
                    br = wintypes.DWORD(0)
                    gor_ok = k32.GetOverlappedResult(hdir, ctypes.byref(ov), ctypes.byref(br), False)
                    if self._stop_requested:
                        break
                    if not gor_ok:
                        err = ctypes.get_last_error()
                        self._last_error = err
                        if err == _WIN32_ERROR_OPERATION_ABORTED:
                            break
                        if err == _WIN32_ERROR_NOTIFY_ENUM_DIR:
                            self._record_overflow()
                            continue
                        with self._lock:
                            self._active = False
                        break

                    nbytes = int(br.value)
                    if nbytes <= 0:
                        self._record_overflow()
                        continue

                    data = buf.raw[:nbytes]
                    raw_events: list[tuple[int, str]] = []
                    off = 0
                    while off + 12 <= nbytes:
                        next_off, action, name_len = struct.unpack_from("<III", data, off)
                        name_end = off + 12 + name_len
                        if name_end <= nbytes and name_len > 0:
                            raw_name = data[off + 12 : name_end].decode("utf-16-le", errors="replace")
                            raw_events.append((int(action), raw_name))
                        if next_off == 0 or next_off < 12 or off + next_off > nbytes:
                            break
                        off += next_off

                    if raw_events:
                        try:
                            self._handle_fs_events(raw_events)
                        except Exception:
                            self._record_overflow()
                    continue

                # Unexpected WaitForMultipleObjects return -> cancel cleanly and deactivate
                cancel_ok = k32.CancelIoEx(hdir, ctypes.byref(ov))
                cancel_err = 0 if cancel_ok else ctypes.get_last_error()
                br = wintypes.DWORD(0)
                k32.GetOverlappedResult(
                    hdir,
                    ctypes.byref(ov),
                    ctypes.byref(br),
                    bool(cancel_ok or cancel_err == _WIN32_ERROR_NOT_FOUND),
                )
                self._last_error = ctypes.get_last_error()
                with self._lock:
                    self._active = False
                break
        finally:
            with self._lock:
                self._active = False
            if first_arm:
                self._ready_ev.set()
            if not self._stop_requested:
                # Release directory handle immediately on unexpected exit
                self._close_dir_handle_locked()

    def current_gen(self) -> tuple[int, int]:
        """Return (gen, git_head_gen) sequence counters."""
        with self._lock:
            return self._gen, self._git_head_gen

    def poll_since(self, since_seq: int, since_head_seq: int = 0, max_dirty: int = 32) -> WatchDelta:
        """Compute delta since `(since_seq, since_head_seq)`."""
        s_seq = int(since_seq or 0)
        s_hseq = int(since_head_seq or 0)
        cap = max(1, int(max_dirty))
        with self._lock:
            active = bool(self._active)
            cur_gen = self._gen
            cur_hgen = self._git_head_gen
            if not active:
                return WatchDelta(
                    watch_active=False,
                    clean=False,
                    needs_full_rescan=True,
                    gen=cur_gen,
                    git_head_gen=cur_hgen,
                    dirty_rels=(),
                )
            if (
                s_seq <= 0
                or s_seq > cur_gen
                or self._overflow_gen > s_seq
                or self._ring_evicted_gen > s_seq
            ):
                return WatchDelta(
                    watch_active=True,
                    clean=False,
                    needs_full_rescan=True,
                    gen=cur_gen,
                    git_head_gen=cur_hgen,
                    dirty_rels=(),
                )
            if cur_gen == s_seq:
                return WatchDelta(
                    watch_active=True,
                    clean=(cur_hgen == s_hseq),
                    needs_full_rescan=False,
                    gen=cur_gen,
                    git_head_gen=cur_hgen,
                    dirty_rels=(),
                )

            seen: set[str] = set()
            dirty: list[str] = []
            exceeded = False
            for ev_gen, rel in self._ring:
                if ev_gen <= s_seq:
                    continue
                if rel not in seen:
                    seen.add(rel)
                    dirty.append(rel)
                    if len(dirty) > cap:
                        exceeded = True
                        break
            if exceeded:
                return WatchDelta(
                    watch_active=True,
                    clean=False,
                    needs_full_rescan=True,
                    gen=cur_gen,
                    git_head_gen=cur_hgen,
                    dirty_rels=tuple(dirty[:cap]),
                )
            return WatchDelta(
                watch_active=True,
                clean=False,
                needs_full_rescan=False,
                gen=cur_gen,
                git_head_gen=cur_hgen,
                dirty_rels=tuple(dirty),
            )

    def mark_paths_dirty(self, rel_paths: list[str] | tuple[str, ...] = ()) -> int:
        """Manually inject dirty paths (or trigger full-rescan overflow when empty)."""
        with self._lock:
            if not rel_paths:
                self._gen += 1
                self._overflow_gen = self._gen
                return self._gen
            added = 0
            for raw_rp in rel_paths:
                rel = _normalize_watch_rel(raw_rp, self._repo_root)
                if not rel:
                    continue
                self._gen += 1
                if self._ring.maxlen is not None and len(self._ring) >= self._ring.maxlen:
                    ev_gen, _ = self._ring.popleft()
                    if ev_gen > self._ring_evicted_gen:
                        self._ring_evicted_gen = ev_gen
                self._ring.append((self._gen, rel))
                added += 1
            if added == 0:
                self._gen += 1
                self._overflow_gen = self._gen
            return self._gen

    def close(self) -> None:
        """Idempotently cancel pending I/O, join worker thread, and close all Win32 handles (< 5 ms)."""
        with self._lifecycle_lock:
            if self._closed:
                return
            self._closed = True
            self._stop_requested = True
            with self._lock:
                self._active = False
            with self._handle_lock:
                h_stop = self._h_stop
            th = self._thread

        k32 = _get_win32_k32()
        if h_stop is not None and h_stop != 0 and h_stop != _WIN32_INVALID_HANDLE_VALUE and k32 is not None:
            try:
                k32.SetEvent(h_stop)
            except Exception:
                pass
        if th is not None and th.is_alive() and threading.current_thread() is not th:
            th.join(timeout=1.0)
            if th.is_alive() and k32 is not None:
                with self._handle_lock:
                    hd = self._hdir
                if hd is not None and hd != _WIN32_INVALID_HANDLE_VALUE:
                    try:
                        k32.CancelIoEx(hd, None)
                    except Exception:
                        pass
                th.join(timeout=0.5)
        self._close_all_handles_locked()
        self._buf = None
        self._ov = None


RepoWatcher = Win32RepoWatcher


class _WatchStartFailed(Exception):
    pass


def _atexit_close_watch_manager(mgr_ref: "weakref.ReferenceType[RepoWatchManager]") -> None:
    mgr = mgr_ref()
    if mgr is not None:
        try:
            mgr.close_all()
        except Exception:
            pass


class RepoWatchManager:
    """Thin facade coordinating per-repo Win32RepoWatcher lifecycle via HotRepoCacheRegistry."""

    def __init__(self, registry: HotRepoCacheRegistry | None = None, *, register_atexit: bool = True) -> None:
        self._registry = registry
        if register_atexit:
            atexit.register(_atexit_close_watch_manager, weakref.ref(self))

    def _reg(self) -> HotRepoCacheRegistry:
        return self._registry if self._registry is not None else get_hot_repo_registry()

    def get_watcher(self, repo_root: str | Path) -> Win32RepoWatcher | None:
        if os.name != "nt" or not repo_root:
            return None
        reg = self._reg()
        # 0-syscall warm fast path when already pinned in HotRepoCacheRegistry
        fast_existing = reg.get(repo_root, SLOT_REPO_WATCHER)
        if fast_existing is not None and fast_existing.watch_active:
            return fast_existing

        if is_ephemeral_repo_path(repo_root):
            return None
        try:
            _rid, canon_root = ace_repo_id(repo_root)
        except OSError:
            return None
        if not canon_root or is_ephemeral_repo_path(canon_root) or not os.path.isdir(canon_root):
            return None

        existing = reg.get(canon_root, SLOT_REPO_WATCHER)
        if existing is not None:
            if existing.watch_active:
                return existing
            reg.invalidate(canon_root, slot=SLOT_REPO_WATCHER)

        def _factory() -> Win32RepoWatcher:
            w = Win32RepoWatcher(canon_root, allow_ephemeral=False)
            if not w.start():
                w.close()
                raise _WatchStartFailed()
            return w

        try:
            w = reg.get_or_create(canon_root, SLOT_REPO_WATCHER, _factory)
        except _WatchStartFailed:
            return None
        if w is not None and not w.watch_active:
            reg.invalidate(canon_root, slot=SLOT_REPO_WATCHER)
            return None
        return w

    def release_watcher(self, repo_root: str | Path) -> bool:
        if not repo_root:
            return False
        return self._reg().invalidate(repo_root, slot=SLOT_REPO_WATCHER) > 0

    def unwatch(self, repo_root: str | Path) -> bool:
        """Explicitly stop watching `repo_root` and release its Win32 handle."""
        return self.release_watcher(repo_root)

    def get_dirty_paths(
        self,
        repo_root: str | Path,
        since_seq: int,
        since_head_seq: int = 0,
        max_dirty: int = 32,
    ) -> WatchDelta:
        w = self.get_watcher(repo_root)
        if w is None:
            return WatchDelta(
                watch_active=False,
                clean=False,
                needs_full_rescan=True,
                gen=0,
                git_head_gen=0,
                dirty_rels=(),
            )
        return w.poll_since(since_seq, since_head_seq=since_head_seq, max_dirty=max_dirty)

    def notify_changed(
        self,
        repo_root: str | Path,
        rel_paths: list[str] | tuple[str, ...] = (),
    ) -> None:
        if not repo_root or is_ephemeral_repo_path(repo_root):
            return
        w = self._reg().get(repo_root, SLOT_REPO_WATCHER)
        if w is not None and w.watch_active:
            w.mark_paths_dirty(rel_paths)

    def close_all(self) -> int:
        return self._reg().invalidate(None, slot=SLOT_REPO_WATCHER)

    def shutdown_all(self) -> int:
        """Stop all active repo watchers and release all directory handles."""
        return self.close_all()


_WATCH_MGR_LOCK = threading.Lock()
_WATCH_MGR: RepoWatchManager | None = None


def get_repo_watch_manager() -> RepoWatchManager:
    global _WATCH_MGR
    with _WATCH_MGR_LOCK:
        if _WATCH_MGR is None:
            _WATCH_MGR = RepoWatchManager()
        return _WATCH_MGR


def get_repo_watcher(repo_root: str | Path) -> Win32RepoWatcher | None:
    return get_repo_watch_manager().get_watcher(repo_root)


def release_repo_watcher(repo_root: str | Path) -> bool:
    return get_repo_watch_manager().release_watcher(repo_root)


def unwatch(repo_root: str | Path) -> bool:
    return release_repo_watcher(repo_root)


def shutdown_all_watchers() -> int:
    return get_repo_watch_manager().shutdown_all()


def get_dirty_paths(
    repo_root: str | Path,
    since_seq: int,
    since_head_seq: int = 0,
    max_dirty: int = 32,
) -> WatchDelta:
    return get_repo_watch_manager().get_dirty_paths(
        repo_root,
        since_seq,
        since_head_seq=since_head_seq,
        max_dirty=max_dirty,
    )


def notify_repo_paths_changed(
    repo_root: str | Path,
    rel_paths: list[str] | tuple[str, ...] = (),
) -> None:
    get_repo_watch_manager().notify_changed(repo_root, rel_paths=rel_paths)


def get_fast_repo_fingerprint(
    repo_root: str | Path,
    skip_fn: Callable[[str, tuple[str, ...]], bool] | None = should_skip_dir,
) -> tuple[str, list[tuple[str, int, int]]]:
    """Watcher-accelerated drop-in for `compute_repo_fingerprint()`.

    Returns exact same `(fp_sha1, walked_files)` 2-tuple. On non-ephemeral repos with an
    active Win32RepoWatcher and clean delta, returns cached snapshot in < 0.05 ms with
    0 `os.scandir` and 0 `os.path.realpath` syscalls; falls back transparently to
    `compute_repo_fingerprint()` on miss, dirty event, or ephemeral/non-Windows paths.
    """
    if not repo_root:
        return hashlib.sha1(b"").hexdigest(), []

    if skip_fn is should_skip_dir:
        skip_tag = "default"
    elif skip_fn is None:
        skip_tag = "none"
    else:
        fn_name = getattr(skip_fn, "__name__", "custom") or "custom"
        skip_tag = f"{fn_name}_{id(skip_fn):x}" if fn_name == "<lambda>" else fn_name

    # Fast 0-syscall check if watcher & fingerprint are already pinned
    watcher = get_repo_watcher(repo_root)
    reg = get_hot_repo_registry()
    if watcher is not None:
        req_norm = norm_path_key(repo_root)
        canon_norm = norm_path_key(watcher.repo_root)
        if req_norm == canon_norm:
            slot_key = f"{SLOT_REPO_FP_SNAP}:{skip_tag}"
        else:
            sub_tag = hashlib.sha1(req_norm.encode("utf-8", errors="replace")).hexdigest()[:8]
            slot_key = f"{SLOT_REPO_FP_SNAP}:{skip_tag}:{sub_tag}"

        cached = reg.get(repo_root, slot_key)
        if isinstance(cached, tuple) and len(cached) == 4:
            c_gen, c_hgen, c_fp, c_files = cached
            delta = watcher.poll_since(int(c_gen), int(c_hgen))
            if delta.watch_active and delta.clean:
                return str(c_fp), list(c_files)
        # Arm / capture gen BEFORE scanning so concurrent edits invalidate on next call
        gen_before, hgen_before = watcher.current_gen()
        fp_sha1, walked_files = compute_repo_fingerprint(repo_root, skip_fn=skip_fn)
        reg.set(repo_root, slot_key, (gen_before, hgen_before, fp_sha1, tuple(walked_files)))
        return fp_sha1, walked_files

    return compute_repo_fingerprint(repo_root, skip_fn=skip_fn)


_SQLITE_INIT_REGISTRY_LOCK = threading.Lock()
_SQLITE_INIT_PATH_LOCKS: dict[str, threading.Lock] = {}
_SQLITE_SCHEMA_READY: set[tuple[str, str]] = set()


def _sqlite_busy_sleep(attempt: int) -> None:
    """Bounded jittered sleep for SQLITE_BUSY / SQLITE_LOCKED retry loops."""
    base = min(0.005 * (attempt + 1), 0.15)
    time.sleep(base + random.uniform(0.001, 0.015))


def _is_sqlite_busy_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def get_sqlite_path_lock(db_path: str | Path) -> tuple[str, threading.Lock]:
    """Return canonical path key and process-local Lock for serializing WAL/DDL/write init."""
    key = os.path.normcase(os.path.abspath(str(db_path)))
    with _SQLITE_INIT_REGISTRY_LOCK:
        lk = _SQLITE_INIT_PATH_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _SQLITE_INIT_PATH_LOCKS[key] = lk
        return key, lk


def _db_file_empty_or_missing(p: Path) -> bool:
    try:
        return p.stat().st_size == 0
    except OSError:
        return True


def connect_sqlite_wal(
    db_path: str | Path,
    ddl: list[str] | tuple[str, ...] = (),
    schema_tag: str = "",
    timeout: float = 10.0,
    isolation_level: str | None = None,
    foreign_keys: bool = True,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Open SQLite WAL DB safely under concurrent threads/processes without WAL-init races."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    key, lk = get_sqlite_path_lock(p)
    con = sqlite3.connect(
        str(p),
        timeout=timeout,
        isolation_level=isolation_level,
        check_same_thread=check_same_thread,
    )
    try:
        # Always set busy_timeout first before any other PRAGMA or DDL.
        con.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
        if foreign_keys:
            con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA synchronous=NORMAL")
        ready_key = (key, schema_tag) if schema_tag else None
        need_init = (ready_key is None) or (ready_key not in _SQLITE_SCHEMA_READY) or _db_file_empty_or_missing(p)
        if not need_init and ddl:
            try:
                sv = int((con.execute("PRAGMA schema_version").fetchone() or (0,))[0])
                if sv == 0:
                    need_init = True
            except Exception:
                need_init = True
        if need_init:
            with lk:
                need_again = (ready_key is None) or (ready_key not in _SQLITE_SCHEMA_READY) or _db_file_empty_or_missing(p)
                if not need_again and ddl:
                    try:
                        sv = int((con.execute("PRAGMA schema_version").fetchone() or (0,))[0])
                        if sv == 0:
                            need_again = True
                    except Exception:
                        need_again = True
                if need_again:
                    for attempt in range(25):
                        try:
                            cur = con.execute("PRAGMA journal_mode").fetchone()
                            if not cur or str(cur[0]).lower() != "wal":
                                con.execute("PRAGMA journal_mode=WAL")
                            for stmt in ddl:
                                if stmt.strip():
                                    con.execute(stmt)
                            if isolation_level is not None:
                                con.commit()
                            if ready_key is not None:
                                _SQLITE_SCHEMA_READY.add(ready_key)
                            break
                        except sqlite3.OperationalError as exc:
                            if _is_sqlite_busy_error(exc) and attempt < 24:
                                try:
                                    con.rollback()
                                except Exception:
                                    pass
                                _sqlite_busy_sleep(attempt)
                                continue
                            raise
        return con
    except Exception:
        try:
            con.close()
        except Exception:
            pass
        raise


def sqlite_write_immediate(con: sqlite3.Connection, db_path: str | Path, fn: Callable[[], Any]) -> Any:
    """Execute a write batch inside BEGIN IMMEDIATE with per-path lock and jittered SQLITE_BUSY backoff."""
    _key, lk = get_sqlite_path_lock(db_path)
    with lk:
        for attempt in range(25):
            started = False
            try:
                if not con.in_transaction:
                    con.execute("BEGIN IMMEDIATE")
                    started = True
                res = fn()
                if started or con.in_transaction:
                    con.execute("COMMIT")
                return res
            except sqlite3.OperationalError as exc:
                if started or con.in_transaction:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                if _is_sqlite_busy_error(exc) and attempt < 24:
                    _sqlite_busy_sleep(attempt)
                    continue
                raise
            except Exception:
                if started or con.in_transaction:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                raise


def open_sqlite_wal(
    db_path: str | Path,
    init_wal: bool = False,
    timeout: float = 10.0,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Open SQLite with busy_timeout, synchronous=NORMAL, foreign_keys=ON, and optional WAL+incremental vacuum."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(
        str(p),
        timeout=timeout,
        isolation_level=None,
        check_same_thread=check_same_thread,
    )
    try:
        con.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA synchronous=NORMAL")
        if init_wal:
            _key, lk = get_sqlite_path_lock(p)
            with lk:
                for attempt in range(25):
                    try:
                        try:
                            av = int(con.execute("PRAGMA auto_vacuum").fetchone()[0])
                            if av == 0:
                                con.execute("PRAGMA auto_vacuum=INCREMENTAL")
                        except Exception:
                            pass
                        cur = con.execute("PRAGMA journal_mode").fetchone()
                        if not cur or str(cur[0]).lower() != "wal":
                            con.execute("PRAGMA journal_mode=WAL")
                        break
                    except sqlite3.OperationalError as exc:
                        if _is_sqlite_busy_error(exc) and attempt < 24:
                            _sqlite_busy_sleep(attempt)
                            continue
                        raise
        return con
    except Exception:
        try:
            con.close()
        except Exception:
            pass
        raise


def maybe_incremental_vacuum(con: sqlite3.Connection, pages: int = 200) -> None:
    """Reclaim deleted pages cheaply when auto_vacuum=INCREMENTAL is active."""
    try:
        con.execute(f"PRAGMA incremental_vacuum({int(pages)})")
    except Exception:
        pass


def prune_repo_caches(
    cache_dir: str | Path | None = None,
    max_repos: int = DEFAULT_MAX_REPO_CACHES,
    max_total_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    protect_repo_ids: set[str] | None = None,
    min_age_sec: float = 600.0,
) -> dict[str, int]:
    """LRU-prune per-repo SQLite cache groups to enforce cache ceiling."""
    cdir = Path(cache_dir) if cache_dir is not None else ACE_CACHE_DIR
    if not cdir.is_dir():
        return {"evicted_repos": 0, "freed_bytes": 0}
    protect = set(protect_repo_ids or ())
    now = time.time()
    groups: dict[str, list[Path]] = {}
    for p in cdir.glob("*.db*"):
        nm = p.name
        if nm.startswith(("graph_", "fts_", "contracts_", "ext_oracle_", "batch_fts_")):
            stem = nm.split(".", 1)[0]
            parts = stem.rsplit("_", 1)
            if len(parts) == 2 and len(parts[1]) == 16:
                groups.setdefault(parts[1], []).append(p)

    records: list[tuple[float, int, str, list[Path]]] = []
    total_b = 0
    for rid, files in groups.items():
        mt = 0.0
        sz = 0
        for f in files:
            try:
                st = f.stat()
                mt = max(mt, st.st_mtime)
                sz += st.st_size
            except OSError:
                pass
        total_b += sz
        records.append((mt, sz, rid, files))

    # Oldest last-modified first
    records.sort(key=lambda r: r[0])
    evicted = 0
    freed = 0
    rem_repos = len(records)
    for mt, sz, rid, files in records:
        if rem_repos <= max_repos and total_b <= max_total_bytes:
            break
        if rid in protect or (now - mt) < min_age_sec:
            continue
        ok_all = True
        for f in files:
            try:
                f.unlink(missing_ok=True)
            except OSError:
                ok_all = False
        if ok_all:
            evicted += 1
            freed += sz
            total_b -= sz
            rem_repos -= 1
    return {"evicted_repos": evicted, "freed_bytes": freed}


def reset_treesitter_state() -> None:
    """Reset lazy portable Tree-sitter loader state & cached Language objects (for tests/re-init)."""
    global _TS_LOADED, _TS_AVAILABLE, _TS_MOD, _TS_SOURCE, _TS_LOAD_ERROR
    with _TS_LOCK:
        _TS_LOADED = False
        _TS_AVAILABLE = False
        _TS_MOD = None
        _TS_SOURCE = "none"
        _TS_LOAD_ERROR = ""
        _TS_LANG_CACHE.clear()


def _parse_ver_tuple(ver_str: str) -> tuple[int, ...] | None:
    m = re.match(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?", str(ver_str or ""))
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


def _check_treesitter_compat(ts_mod: Any) -> tuple[bool, str]:
    """Verify tree_sitter >= 0.25 and modern Parser(Language(...)) / LANGUAGE_VERSION >= 14 / QueryCursor API."""
    if ts_mod is None or not hasattr(ts_mod, "Parser") or not hasattr(ts_mod, "Language"):
        return False, "missing Parser/Language attributes"
    ver_str = getattr(ts_mod, "__version__", None)
    if not ver_str:
        try:
            import importlib.metadata as _im_meta
            ver_str = _im_meta.version("tree-sitter")
        except Exception:
            ver_str = ""
    vt = _parse_ver_tuple(str(ver_str)) if ver_str else None
    if vt is not None and vt < (0, 25):
        return False, f"tree_sitter {ver_str} < 0.25 (incompatible API)"
    lang_ver = getattr(ts_mod, "LANGUAGE_VERSION", None)
    if not isinstance(lang_ver, int) or lang_ver < 14:
        return False, f"tree_sitter LANGUAGE_VERSION={lang_ver!r} < 14"
    if not hasattr(ts_mod, "QueryCursor"):
        return False, "tree_sitter missing QueryCursor (pre-0.25 API)"
    return True, str(ver_str or f"abi={lang_ver}")


def _attach_vendor_dirs_ordered(priority_dirs: list[Path]) -> None:
    """Insert candidate directories into sys.path in REVERSE order so index 0 ALWAYS has highest priority."""
    for cand in reversed(priority_dirs):
        if not cand.is_dir():
            continue
        cstr = str(cand)
        norm_c = os.path.normcase(cstr)
        sys.path[:] = [p for p in sys.path if os.path.normcase(p) != norm_c]
        sys.path.insert(0, cstr)
        if hasattr(os, "add_dll_directory"):
            try:
                os.add_dll_directory(cstr)
            except OSError:
                pass
    importlib.invalidate_caches()


def _import_ts_from_explicit_vendor(vdir: Path) -> Any:
    """Import tree_sitter strictly from explicit vendor_dir without silently reusing a shadowed module.

    Snapshots & restores sys.modules['tree_sitter*'] and sys.path atomically on any failure.
    """
    vdir_real = os.path.normcase(os.path.realpath(str(vdir)))
    existing = sys.modules.get("tree_sitter")
    if existing is not None:
        ex_file = getattr(existing, "__file__", None) or ""
        ex_real = os.path.normcase(os.path.realpath(ex_file)) if ex_file else ""
        if ex_real == vdir_real or ex_real.startswith(vdir_real + os.sep) or ex_real.startswith(vdir_real + "/"):
            return existing
    pkg_init = vdir / "tree_sitter" / "__init__.py"
    mod_file = vdir / "tree_sitter.py"
    if not pkg_init.is_file() and not mod_file.is_file():
        raise ModuleNotFoundError(f"No module named 'tree_sitter' in explicit vendor_dir: {vdir}")

    saved_mods = {
        k: sys.modules.pop(k)
        for k in list(sys.modules)
        if k == "tree_sitter" or k.startswith("tree_sitter.")
    }
    old_sys_path = list(sys.path)
    try:
        sys.path[:] = [str(vdir)] + [p for p in old_sys_path if os.path.normcase(p) != os.path.normcase(str(vdir))]
        importlib.invalidate_caches()
        mod = importlib.import_module("tree_sitter")
        mod_file_loaded = getattr(mod, "__file__", None) or ""
        mod_real = os.path.normcase(os.path.realpath(mod_file_loaded)) if mod_file_loaded else ""
        if not (mod_real == vdir_real or mod_real.startswith(vdir_real + os.sep) or mod_real.startswith(vdir_real + "/")):
            raise ModuleNotFoundError(f"Imported tree_sitter ({mod_file_loaded}) outside explicit vendor_dir: {vdir}")
        ok_compat, detail = _check_treesitter_compat(mod)
        if not ok_compat:
            raise ImportError(detail)
        return mod
    except Exception:
        for k in list(sys.modules):
            if k == "tree_sitter" or k.startswith("tree_sitter."):
                sys.modules.pop(k, None)
        sys.modules.update(saved_mods)
        sys.path[:] = old_sys_path
        importlib.invalidate_caches()
        raise


def load_portable_treesitter(
    vendor_dir: str | Path | None = None,
    config_scripts_dir: str | Path | None = None,
) -> tuple[bool, str, str]:
    """Attach vendor_py{XY} > split vendor_core_{py_tag}+vendor_abi3 > .venv_ace and verify tree_sitter >= 0.25.

    Zero-crash pure-Python fallback on non-3.12 or missing wheels; returns (ok, source_label, error_msg).
    """
    global _TS_LOADED, _TS_AVAILABLE, _TS_MOD, _TS_SOURCE, _TS_LOAD_ERROR
    if _TS_LOADED and _TS_AVAILABLE and _TS_MOD is not None and vendor_dir is None and config_scripts_dir is None:
        if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
            return False, "blocked", "tree_sitter explicitly disabled in sys.modules"
        return True, _TS_SOURCE, ""

    with _TS_LOCK:
        if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
            _TS_LOADED = True
            _TS_AVAILABLE = False
            if _TS_MOD is not None:
                _TS_LANG_CACHE.clear()
            _TS_MOD = None
            _TS_SOURCE = "blocked"
            _TS_LOAD_ERROR = "tree_sitter explicitly disabled in sys.modules"
            return False, _TS_SOURCE, _TS_LOAD_ERROR

        py_tag = f"py{sys.version_info.major}{sys.version_info.minor}"
        scripts_dir = Path(config_scripts_dir) if config_scripts_dir is not None else SCRIPTS_DIR

        priority_entries: list[tuple[Path, str]] = []
        if vendor_dir is not None:
            v_override = Path(vendor_dir)
            if not v_override.is_dir():
                if _TS_MOD is not None:
                    _TS_LANG_CACHE.clear()
                _TS_MOD = None
                _TS_AVAILABLE = False
                _TS_SOURCE = "vendor_override"
                _TS_LOAD_ERROR = f"vendor_dir not found: {v_override}"
                _TS_LOADED = True
                return False, _TS_SOURCE, _TS_LOAD_ERROR
            # Explicit vendor_dir has STRICT highest priority; NEVER fall through to default .venv_ace!
            priority_entries.append((v_override, "vendor_override"))
            if config_scripts_dir is not None:
                v_abi3_opt = scripts_dir / "vendor_abi3"
                if v_abi3_opt.is_dir():
                    priority_entries.append((v_abi3_opt, "vendor_abi3"))
        else:
            v_bundle = scripts_dir / f"vendor_{py_tag}"
            v_core = scripts_dir / f"vendor_core_{py_tag}"
            v_abi3 = scripts_dir / "vendor_abi3"
            v_venv = scripts_dir / ".venv_ace" / "Lib" / "site-packages"

            if v_bundle.is_dir():
                priority_entries.append((v_bundle, f"vendor_{py_tag}"))
                if v_abi3.is_dir():
                    priority_entries.append((v_abi3, "vendor_abi3"))
            elif v_core.is_dir():
                priority_entries.append((v_core, f"vendor_core_{py_tag}"))
                if v_abi3.is_dir():
                    priority_entries.append((v_abi3, "vendor_abi3"))
            else:
                if v_abi3.is_dir():
                    priority_entries.append((v_abi3, "vendor_abi3"))
                if v_venv.is_dir():
                    priority_entries.append((v_venv, "venv_site_packages"))

        if priority_entries:
            _attach_vendor_dirs_ordered([p for p, _ in priority_entries])

        attached_labels = [lbl for _, lbl in priority_entries]
        src_label = "+".join(attached_labels) if attached_labels else "system"
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                if vendor_dir is not None:
                    ts_mod = _import_ts_from_explicit_vendor(Path(vendor_dir))
                    mod_file = getattr(ts_mod, "__file__", None) or ""
                    v_real = os.path.normcase(os.path.realpath(str(Path(vendor_dir))))
                    m_real = os.path.normcase(os.path.realpath(mod_file)) if mod_file else ""
                    if not m_real or not (
                        m_real == v_real or m_real.startswith(v_real + os.sep) or m_real.startswith(v_real + "/")
                    ):
                        raise ImportError(
                            f"tree_sitter resolved outside explicit vendor_dir ({mod_file!r} not under {str(vendor_dir)!r})"
                        )
                else:
                    ts_mod = importlib.import_module("tree_sitter")
            ok_compat, detail = _check_treesitter_compat(ts_mod)
            if not ok_compat:
                _TS_LANG_CACHE.clear()
                _TS_MOD = None
                _TS_AVAILABLE = False
                _TS_SOURCE = src_label
                _TS_LOAD_ERROR = detail
            else:
                if ts_mod is not _TS_MOD:
                    _TS_LANG_CACHE.clear()
                _TS_MOD = ts_mod
                _TS_AVAILABLE = True
                _TS_SOURCE = src_label
                _TS_LOAD_ERROR = ""
        except Exception as exc:
            _TS_LANG_CACHE.clear()
            _TS_MOD = None
            _TS_AVAILABLE = False
            _TS_SOURCE = src_label
            _TS_LOAD_ERROR = f"{type(exc).__name__}: {exc}"
        finally:
            _TS_LOADED = True

        return _TS_AVAILABLE, _TS_SOURCE, _TS_LOAD_ERROR


def load_venv_treesitter() -> tuple[bool, str]:
    """Backward-compatible lazy Tree-sitter loader prioritizing portable vendor_py{XY} over .venv_ace."""
    ok, _src, err = load_portable_treesitter()
    return ok, err


def get_ts_parser(lang: str) -> Any | None:
    """Return a Tree-sitter Parser(Language(...)) for `lang`, or None if unavailable (zero-crash fallback)."""
    if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
        return None
    if not _TS_LOADED:
        load_portable_treesitter()
    if _TS_MOD is None or not _TS_AVAILABLE:
        return None
    key = "c_sharp" if lang == "csharp" else lang
    with _TS_LOCK:
        cached = _TS_LANG_CACHE.get(key)
        if cached is not None:
            return _TS_MOD.Parser(cached)
        spec = _TS_GRAMMAR_SPECS.get(key)
        if spec is None:
            return None
        mod_name, fn_name = spec
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                gmod = importlib.import_module(mod_name)
                lang_obj = _TS_MOD.Language(getattr(gmod, fn_name)())
            _TS_LANG_CACHE[key] = lang_obj
            return _TS_MOD.Parser(lang_obj)
        except Exception:
            return None


def sha1_text_normalized(text: str) -> str:
    """Stable SHA-1 of symbol body ignoring CRLF/LF differences and trailing whitespace."""
    norm = "\n".join(ln.rstrip() for ln in text.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()
    return hashlib.sha1(norm.encode("utf-8", errors="replace")).hexdigest()[:16]


def sha256_text_normalized(text: str, *, full: bool = False) -> str:
    """Stable SHA-256 of symbol body ignoring CRLF/LF differences and trailing whitespace.

    Returns 16-hex compact prefix by default, or full 64-hex digest when full=True.
    """
    norm = "\n".join(ln.rstrip() for ln in text.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()
    digest = hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()
    return digest if full else digest[:16]


def ensure_admin_tables(con: sqlite3.Connection) -> None:
    """Idempotently create all 5 WAL v11 Admin Mode tables, 6 indexes, and singleton mode row."""
    was_in_tx = bool(con.in_transaction)
    for attempt in range(25):
        try:
            for stmt in _ADMIN_SCHEMA_STMTS:
                con.execute(stmt)
            con.execute(
                "INSERT OR IGNORE INTO admin_mode_state(id, mode, updated_at) VALUES (1, 'default', 0)"
            )
            if not was_in_tx and con.in_transaction:
                con.commit()
            break
        except sqlite3.OperationalError as exc:
            if not was_in_tx and con.in_transaction:
                try:
                    con.rollback()
                except Exception:
                    pass
            if _is_sqlite_busy_error(exc) and attempt < 24:
                _sqlite_busy_sleep(attempt)
                continue
            raise


def ensure_ultracode_tables(con: sqlite3.Connection) -> None:
    """Idempotently create all 6 WAL v12 UltraCode tables, 7 indexes, and singleton state row."""
    was_in_tx = bool(con.in_transaction)
    for attempt in range(25):
        try:
            for stmt in _ULTRACODE_SCHEMA_STMTS:
                con.execute(stmt)
            con.execute(
                "INSERT OR IGNORE INTO ultracode_state(id, enabled, never_elevate_permissions, updated_at) "
                "VALUES (1, 0, 1, 0)"
            )
            if not was_in_tx and con.in_transaction:
                con.commit()
            break
        except sqlite3.OperationalError as exc:
            if not was_in_tx and con.in_transaction:
                try:
                    con.rollback()
                except Exception:
                    pass
            if _is_sqlite_busy_error(exc) and attempt < 24:
                _sqlite_busy_sleep(attempt)
                continue
            raise


def ensure_ace_state_schema(con: sqlite3.Connection) -> None:
    """Idempotently create ACE state tables (repo_knowledge, repo_world_snapshots, ace_branches, ace_handles, admin_*, ultracode_*)."""
    schema_sql = """
        CREATE TABLE IF NOT EXISTS repo_knowledge (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo_id TEXT NOT NULL,
            repo_root TEXT NOT NULL DEFAULT '',
            key TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'invariant',
            value TEXT NOT NULL,
            git_sha TEXT NOT NULL DEFAULT '',
            agent_cid TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            verified_at REAL NOT NULL,
            UNIQUE(repo_id, key)
        );
        CREATE TABLE IF NOT EXISTS repo_knowledge_anchors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entry_id INTEGER NOT NULL REFERENCES repo_knowledge(id) ON DELETE CASCADE,
            rel_path TEXT NOT NULL,
            norm_path TEXT NOT NULL,
            symbol_name TEXT NOT NULL DEFAULT '',
            body_sha1 TEXT NOT NULL DEFAULT '',
            body_sha256 TEXT NOT NULL DEFAULT '',
            file_mtime_ns INTEGER NOT NULL DEFAULT 0,
            file_size INTEGER NOT NULL DEFAULT -1
        );
        CREATE INDEX IF NOT EXISTS idx_rk_repo ON repo_knowledge(repo_id, kind);
        CREATE INDEX IF NOT EXISTS idx_rka_entry ON repo_knowledge_anchors(entry_id);
        CREATE INDEX IF NOT EXISTS idx_rka_norm ON repo_knowledge_anchors(norm_path);
        CREATE VIRTUAL TABLE IF NOT EXISTS repo_knowledge_fts USING fts5(
            key, kind, value, content='repo_knowledge', content_rowid='id', tokenize='unicode61'
        );
        CREATE TRIGGER IF NOT EXISTS rk_ai AFTER INSERT ON repo_knowledge BEGIN
            INSERT INTO repo_knowledge_fts(rowid, key, kind, value) VALUES (new.id, new.key, new.kind, new.value);
        END;
        CREATE TRIGGER IF NOT EXISTS rk_ad AFTER DELETE ON repo_knowledge BEGIN
            INSERT INTO repo_knowledge_fts(repo_knowledge_fts, rowid, key, kind, value) VALUES ('delete', old.id, old.key, old.kind, old.value);
        END;
        CREATE TRIGGER IF NOT EXISTS rk_au AFTER UPDATE ON repo_knowledge BEGIN
            INSERT INTO repo_knowledge_fts(repo_knowledge_fts, rowid, key, kind, value) VALUES ('delete', old.id, old.key, old.kind, old.value);
            INSERT INTO repo_knowledge_fts(rowid, key, kind, value) VALUES (new.id, new.key, new.kind, new.value);
        END;

        CREATE TABLE IF NOT EXISTS repo_world_snapshots (
            repo_id TEXT PRIMARY KEY,
            repo_root TEXT NOT NULL,
            git_head TEXT NOT NULL DEFAULT '',
            repo_fp TEXT NOT NULL DEFAULT '',
            summary_md TEXT NOT NULL,
            top_hubs_json TEXT NOT NULL DEFAULT '[]',
            recipes_json TEXT NOT NULL DEFAULT '[]',
            tests_for_json TEXT NOT NULL DEFAULT '{}',
            modules_json TEXT NOT NULL DEFAULT '[]',
            invariants_json TEXT NOT NULL DEFAULT '[]',
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rws_updated ON repo_world_snapshots(updated_at DESC);

        CREATE TABLE IF NOT EXISTS ace_branches (
            branch_id TEXT PRIMARY KEY,
            root_cid TEXT NOT NULL,
            parent_cid TEXT NOT NULL DEFAULT '',
            child_cid TEXT NOT NULL DEFAULT '',
            repo_id TEXT NOT NULL,
            repo_root TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'implement',
            isolation_kind TEXT NOT NULL DEFAULT 'cow',
            jail_root TEXT NOT NULL DEFAULT '',
            base_dir TEXT NOT NULL DEFAULT '',
            goal TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active',
            base_sha TEXT NOT NULL DEFAULT '',
            dirty_base_patch TEXT NOT NULL DEFAULT '',
            patch_diff TEXT NOT NULL DEFAULT '',
            revert_diff TEXT NOT NULL DEFAULT '',
            staged_files_json TEXT NOT NULL DEFAULT '{}',
            verify_cmd TEXT NOT NULL DEFAULT '',
            verify_rc INTEGER,
            verify_patch_sha256 TEXT NOT NULL DEFAULT '',
            verify_output TEXT NOT NULL DEFAULT '',
            reasoning_summary TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '[]',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_branches_repo ON ace_branches(repo_id, status, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_branches_root ON ace_branches(root_cid, updated_at DESC);
        CREATE VIRTUAL TABLE IF NOT EXISTS ace_branches_fts USING fts5(
            branch_id, goal, reasoning_summary, status, content='ace_branches', content_rowid='rowid', tokenize='unicode61'
        );
        CREATE TRIGGER IF NOT EXISTS ab_ai AFTER INSERT ON ace_branches BEGIN
            INSERT INTO ace_branches_fts(rowid, branch_id, goal, reasoning_summary, status) VALUES (new.rowid, new.branch_id, new.goal, new.reasoning_summary, new.status);
        END;
        CREATE TRIGGER IF NOT EXISTS ab_ad AFTER DELETE ON ace_branches BEGIN
            INSERT INTO ace_branches_fts(ace_branches_fts, rowid, branch_id, goal, reasoning_summary, status) VALUES ('delete', old.rowid, old.branch_id, old.goal, old.reasoning_summary, old.status);
        END;
        CREATE TRIGGER IF NOT EXISTS ab_au AFTER UPDATE ON ace_branches BEGIN
            INSERT INTO ace_branches_fts(ace_branches_fts, rowid, branch_id, goal, reasoning_summary, status) VALUES ('delete', old.rowid, old.branch_id, old.goal, old.reasoning_summary, old.status);
            INSERT INTO ace_branches_fts(rowid, branch_id, goal, reasoning_summary, status) VALUES (new.rowid, new.branch_id, new.goal, new.reasoning_summary, new.status);
        END;

        CREATE TABLE IF NOT EXISTS ace_handles (
            handle_id TEXT PRIMARY KEY,
            root_cid TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'spill',
            label TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL DEFAULT '',
            byte_len INTEGER NOT NULL DEFAULT 0,
            line_count INTEGER NOT NULL DEFAULT 0,
            sha1 TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL DEFAULT 0,
            last_used_at REAL NOT NULL DEFAULT 0
        );
        """
    for attempt in range(25):
        try:
            con.executescript(schema_sql)
            # Idempotent schema migrations for existing DBs
            cols = {r[1] for r in con.execute("PRAGMA table_info(ace_branches)").fetchall()}
            if "verify_patch_sha256" not in cols:
                con.execute("ALTER TABLE ace_branches ADD COLUMN verify_patch_sha256 TEXT NOT NULL DEFAULT ''")
            rka_cols = {r[1] for r in con.execute("PRAGMA table_info(repo_knowledge_anchors)").fetchall()}
            if rka_cols and "body_sha256" not in rka_cols:
                con.execute("ALTER TABLE repo_knowledge_anchors ADD COLUMN body_sha256 TEXT NOT NULL DEFAULT ''")
            rws_cols = {r[1] for r in con.execute("PRAGMA table_info(repo_world_snapshots)").fetchall()}
            if rws_cols:
                for col_name, col_def in (
                    ("repo_fp", "TEXT NOT NULL DEFAULT ''"),
                    ("tests_for_json", "TEXT NOT NULL DEFAULT '{}'"),
                    ("modules_json", "TEXT NOT NULL DEFAULT '[]'"),
                    ("invariants_json", "TEXT NOT NULL DEFAULT '[]'"),
                ):
                    if col_name not in rws_cols:
                        con.execute(f"ALTER TABLE repo_world_snapshots ADD COLUMN {col_name} {col_def}")
            has_fm = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='file_mutations'"
            ).fetchone()
            if has_fm:
                con.execute("CREATE INDEX IF NOT EXISTS idx_fm_ns ON file_mutations(mutated_at_ns DESC)")
            hcols = _migrate_handles_schema(con)
            ensure_admin_tables(con)
            ensure_ultracode_tables(con)
            db_key = _sqlite_db_cache_key(con)
            if db_key:
                with _HANDLES_SCHEMA_LOCK:
                    _HANDLES_SCHEMA_READY.add(db_key)
                    _HANDLES_SCHEMA_COLS[db_key] = set(hcols)
            break
        except sqlite3.OperationalError as exc:
            if _is_sqlite_busy_error(exc) and attempt < 24:
                _sqlite_busy_sleep(attempt)
                continue
            raise


# Backward-compatible alias preserved for existing callers
ensure_ace_state_v6_schema = ensure_ace_state_schema


# ---------------------------------------------------------------------------
# Repo World Model 2.0 (Single Source of Truth — Eliminates B4 [WORLD_DRIFT])
# ---------------------------------------------------------------------------
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_WORLD_KIND_PRIOR: dict[str, float] = {
    "invariant": 1.35,
    "hotspot": 1.25,
    "contract": 1.20,
    "decision": 1.15,
    "recipe": 1.10,
    "fact": 1.00,
}


def _tokenize_world_query(text: str) -> list[str]:
    """Extract lowercase search tokens (including CamelCase & snake_case sub-tokens)."""
    raw = str(text or "").strip()
    if not raw:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[^A-Za-z0-9_]+", raw):
        if len(part) < 2:
            continue
        low = part.lower()
        if low not in seen:
            seen.add(low)
            out.append(low)
        for sub in _CAMEL_SPLIT_RE.split(part):
            for piece in sub.split("_"):
                pl = piece.lower()
                if len(pl) >= 2 and pl not in seen:
                    seen.add(pl)
                    out.append(pl)
    return out[:24]


def _score_world_text(text: str, query_tokens: list[str], query_low: str) -> float:
    """Deterministic BM25-like overlap + exact substring score for task-scoped ranking."""
    if not query_tokens:
        return 1.0
    hay = str(text or "").lower()
    if not hay:
        return 0.0
    hay_tokens = set(_tokenize_world_query(hay))
    score = 0.0
    if query_low and len(query_low) >= 3 and query_low in hay:
        score += 4.0
    for tok in query_tokens:
        if tok in hay_tokens:
            score += 2.0
        elif tok in hay:
            score += 1.0
    if score <= 0.0:
        return 0.0
    # Mild length normalization so concise relevant items outrank noisy blobs
    norm_denom = 1.0 + 0.15 * max(0.0, (len(hay_tokens) / 24.0) - 1.0)
    return score / norm_denom


def _sha_hashes_match(cur_hash: str, rec_hash: str) -> bool:
    """Compare full 64-hex or compact 16-hex hashes cleanly."""
    a = str(cur_hash or "").strip().lower()
    b = str(rec_hash or "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    if len(a) >= 16 and len(b) >= 16:
        return a.startswith(b) or b.startswith(a)
    return False


def extract_symbol_hash_from_contract(
    cdict: dict[str, Any] | None,
    symbol_name: str,
) -> tuple[str, str]:
    """Lookup cached `(body_sha256, body_sha1)` from a contract dict with 0 extra disk parses."""
    if not isinstance(cdict, dict) or not symbol_name:
        return "", ""
    sym = symbol_name.strip()
    if not sym:
        return "", ""
    sym_l = sym.lower()

    def _match_entry(names: tuple[str, ...], entry: dict[str, Any]) -> tuple[str, str] | None:
        for nm in names:
            if not nm:
                continue
            nl = nm.lower()
            if nl == sym_l or nl.endswith("." + sym_l) or nl.endswith("::" + sym_l):
                s256 = str(entry.get("body_sha256") or "")
                s1 = str(entry.get("body_sha1") or "")
                if s256 or s1:
                    return s256, s1
        return None

    for cls in (cdict.get("classes") or []):
        if not isinstance(cls, dict):
            continue
        c_name = str(cls.get("name") or "")
        c_qual = str(cls.get("qualname") or "")
        hit = _match_entry((c_name, c_qual), cls)
        if hit is not None:
            return hit
        for m in (cls.get("methods") or []):
            if not isinstance(m, dict):
                continue
            m_name = str(m.get("name") or "")
            m_qual = f"{c_qual}.{m_name}" if c_qual else m_name
            m_short = f"{c_name}.{m_name}" if c_name else m_name
            hit = _match_entry((m_name, m_qual, m_short), m)
            if hit is not None:
                return hit

    for fn in (cdict.get("functions") or []):
        if not isinstance(fn, dict):
            continue
        hit = _match_entry((str(fn.get("name") or ""), str(fn.get("qualname") or "")), fn)
        if hit is not None:
            return hit

    glsl = cdict.get("glsl")
    if isinstance(glsl, dict):
        for fn in (glsl.get("functions") or []):
            if not isinstance(fn, dict):
                continue
            hit = _match_entry((str(fn.get("name") or ""), str(fn.get("qualname") or "")), fn)
            if hit is not None:
                return hit

    return "", ""


def _extract_symbol_hashes_from_file(abs_path: str, symbol_name: str) -> tuple[str, str, bool]:
    """Compute `(body_sha256, body_sha1, found)` directly from source file when contract cache lacks hashes."""
    sym = str(symbol_name or "").strip()
    if not sym or not abs_path or not os.path.isfile(abs_path):
        return "", "", False
    try:
        text = Path(abs_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "", "", False

    lines = text.splitlines()
    ext = os.path.splitext(abs_path)[1].lower()
    sym_l = sym.lower()

    if ext in _PY_EXTS:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            candidates: list[tuple[int, int, int]] = []  # (priority, start_line, end_line)

            def _visit(node: ast.AST, prefix: str = "") -> None:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                        cname = child.name
                        qual = f"{prefix}.{cname}" if prefix else cname
                        s_ln = int(getattr(child, "lineno", 0) or 0)
                        e_ln = int(getattr(child, "end_lineno", s_ln) or s_ln)
                        ql = qual.lower()
                        cl = cname.lower()
                        if ql == sym_l:
                            candidates.append((0, s_ln, e_ln))
                        elif cl == sym_l:
                            candidates.append((1, s_ln, e_ln))
                        elif ql.endswith("." + sym_l):
                            candidates.append((2, s_ln, e_ln))
                        _visit(child, qual)

            _visit(tree)
            if candidates:
                candidates.sort(key=lambda item: (item[0], item[1]))
                _prio, s_ln, e_ln = candidates[0]
                body = "\n".join(lines[max(0, s_ln - 1) : min(len(lines), max(e_ln, s_ln))])
                return sha256_text_normalized(body), sha1_text_normalized(body), True
            return "", "", False

    # Generic brace/declaration fallback for non-Python languages
    short_sym = sym.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
    decl_rx = re.compile(
        rf"\b(?:class|interface|enum|struct|record|trait|fn|func|function|def|void|int|float|double|bool|boolean|auto|public|private|protected|static|async|export)\b[^\n]*\b{re.escape(short_sym)}\b"
    )
    fallback_rx = re.compile(rf"^\s*[\w:<>\[\],*\s&]*\b{re.escape(short_sym)}\s*\(")
    for idx, ln in enumerate(lines):
        if decl_rx.search(ln) or fallback_rx.search(ln):
            # Walk forward matching braces if present
            depth = 0
            saw_brace = False
            end_idx = idx
            for j in range(idx, min(len(lines), idx + 400)):
                line_j = lines[j]
                if "{" in line_j:
                    depth += line_j.count("{")
                    saw_brace = True
                if "}" in line_j:
                    depth -= line_j.count("}")
                end_idx = j
                if saw_brace and depth <= 0:
                    break
                if not saw_brace and j > idx + 3 and ";" in line_j:
                    break
            body = "\n".join(lines[idx : end_idx + 1])
            return sha256_text_normalized(body), sha1_text_normalized(body), True

    return "", "", False


def _lookup_contract_for_rel(contract_cache: Any, rel_path: str) -> dict[str, Any] | None:
    if contract_cache is None or not rel_path:
        return None
    mem_fn = getattr(contract_cache, "get_cached_contract_mem", None)
    if callable(mem_fn):
        try:
            cdict = mem_fn(rel_path)
            if isinstance(cdict, dict) and cdict:
                return cdict
        except Exception:
            pass
    get_fn = getattr(contract_cache, "get_contract", None)
    if callable(get_fn):
        try:
            res = get_fn(rel_path)
            if isinstance(res, tuple) and res and isinstance(res[0], dict):
                return res[0]
            if isinstance(res, dict):
                return res
        except Exception:
            pass
    return None


def _verify_single_anchor(
    repo_root: str,
    rel_path: str,
    norm_path: str,
    symbol_name: str,
    rec_sha256: str,
    rec_sha1: str,
    rec_mtime_ns: int,
    rec_size: int,
    *,
    mutations: dict[str, int] | None = None,
    verified_at_ns: int = 0,
    contract_cache: Any = None,
) -> tuple[bool, str]:
    """Verify per-symbol SHA-256 (or SHA-1 legacy fallback) freshness for one anchor.

    Returns (is_fresh, stale_reason).
    """
    abs_p = norm_path if (norm_path and os.path.isabs(norm_path)) else os.path.abspath(os.path.join(repo_root, rel_path))
    if not rel_path and norm_path:
        try:
            rel_path = os.path.relpath(abs_p, repo_root).replace("\\", "/")
        except ValueError:
            rel_path = norm_path.replace("\\", "/")
    try:
        st = os.stat(abs_p)
    except OSError:
        return False, f"{rel_path or abs_p}(missing)"

    np_key = norm_path or norm_path_key(abs_p)
    has_stat_baseline = (rec_mtime_ns > 0 and rec_size >= 0)
    mut_after = bool(mutations and verified_at_ns > 0 and mutations.get(np_key, 0) > verified_at_ns)
    file_changed = (not has_stat_baseline) or (st.st_mtime_ns != rec_mtime_ns) or (st.st_size != rec_size) or mut_after

    if not file_changed:
        return True, ""

    if symbol_name and (rec_sha256 or rec_sha1):
        cur_s256 = ""
        cur_s1 = ""
        found_sym = False
        cdict = _lookup_contract_for_rel(contract_cache, rel_path)
        if cdict is not None:
            cur_s256, cur_s1 = extract_symbol_hash_from_contract(cdict, symbol_name)
            if (rec_sha256 and cur_s256) or (not rec_sha256 and rec_sha1 and cur_s1):
                found_sym = True
        if not found_sym:
            cur_s256, cur_s1, found_sym = _extract_symbol_hashes_from_file(abs_p, symbol_name)
        if not found_sym:
            return False, f"{rel_path}::{symbol_name}(missing)"
        if rec_sha256:
            if _sha_hashes_match(cur_s256, rec_sha256):
                return True, ""
            return False, f"{rel_path}::{symbol_name}(sha256_changed)"
        if rec_sha1:
            if _sha_hashes_match(cur_s1, rec_sha1):
                return True, ""
            return False, f"{rel_path}::{symbol_name}(sha1_changed)"

    if not has_stat_baseline and not symbol_name and not rec_sha256 and not rec_sha1:
        # Anchor only references file existence without hash/stat baseline -> file exists
        return True, ""

    return False, rel_path or abs_p


def _normalize_invariants_for_store(
    canon_root: str,
    invariants: list[dict[str, Any]] | None,
) -> list[dict[str, Any]] | None:
    if invariants is None:
        return None
    out: list[dict[str, Any]] = []
    for raw in invariants:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        rel_p = str(item.get("rel_path") or item.get("file") or "").strip().replace("\\", "/")
        sym = str(item.get("symbol_name") or item.get("symbol") or "").strip()
        if rel_p:
            item["rel_path"] = rel_p
            abs_p = rel_p if os.path.isabs(rel_p) else os.path.abspath(os.path.join(canon_root, rel_p))
            if os.path.isfile(abs_p):
                try:
                    st = os.stat(abs_p)
                    if not item.get("file_mtime_ns"):
                        item["file_mtime_ns"] = int(st.st_mtime_ns)
                    if item.get("file_size") is None or int(item.get("file_size", -1)) < 0:
                        item["file_size"] = int(st.st_size)
                except OSError:
                    pass
                if sym and not item.get("body_sha256"):
                    s256, s1, found = _extract_symbol_hashes_from_file(abs_p, sym)
                    if found:
                        item["body_sha256"] = s256
                        if not item.get("body_sha1"):
                            item["body_sha1"] = s1
        if sym:
            item["symbol_name"] = sym
        out.append(item)
    return out


def upsert_repo_world_snapshot(
    repo_root: str | Path,
    *,
    summary_md: str = "",
    top_hubs: list[Any] | None = None,
    recipes: list[str] | None = None,
    tests_for: dict[str, list[str]] | None = None,
    modules: list[dict[str, Any]] | None = None,
    invariants: list[dict[str, Any]] | None = None,
    git_head: str = "",
    repo_fp: str = "",
    state_db_path: str | Path | None = None,
    source_action: str = "",
) -> bool:
    """Canonical Repo World Model 2.0 upsert (single source of truth; eliminates B4 [WORLD_DRIFT]).

    - Normalizes `git_head` to canonical 12-char lowercase (`read_git_head_fast(canon_root, short=True)`).
    - Computes canonical `repo_fp` using `get_fast_repo_fingerprint(canon_root, skip_fn=should_skip_dir)`.
    - Preserves existing non-empty sections when a caller passes None/empty.
    - Skips SQLite write when (git_head, repo_fp) and content already match (`0 ms` noop).
    """
    if not repo_root:
        return False
    has_any_payload = bool(
        (summary_md and str(summary_md).strip())
        or top_hubs
        or recipes
        or tests_for
        or modules
        or invariants
    )
    if not has_any_payload:
        return False

    repo_id, canon_root = ace_repo_id(repo_root)
    if git_head and str(git_head).strip():
        g_head = str(git_head).strip().lower()[:12]
    else:
        g_head = read_git_head_fast(canon_root, short=True)

    if os.path.isdir(canon_root):
        r_fp, _ = get_fast_repo_fingerprint(canon_root, skip_fn=should_skip_dir)
    else:
        r_fp = str(repo_fp or "").strip()

    s_md_in = _truncate_utf8_head(str(summary_md), WORLD_SNAPSHOT_MAX_BYTES, prefer_newline=True) if summary_md else ""
    invs_norm = _normalize_invariants_for_store(canon_root, invariants) if invariants else None

    top_hubs_j_in = json.dumps(top_hubs, ensure_ascii=False, separators=(",", ":")) if top_hubs else ""
    recipes_j_in = json.dumps(recipes, ensure_ascii=False, separators=(",", ":")) if recipes else ""
    tests_for_j_in = json.dumps(tests_for, ensure_ascii=False, separators=(",", ":")) if tests_for else ""
    modules_j_in = json.dumps(modules, ensure_ascii=False, separators=(",", ":")) if modules else ""
    invariants_j_in = json.dumps(invs_norm, ensure_ascii=False, separators=(",", ":")) if invs_norm else ""

    sdb = Path(state_db_path) if state_db_path is not None else ACE_STATE_DB
    db_key = norm_path_key(sdb)
    can_pin = (not is_ephemeral_repo_path(canon_root)) and (not is_ephemeral_repo_path(sdb))

    w_gen, w_hgen = (0, 0)
    if can_pin:
        watcher = get_repo_watcher(canon_root)
        if watcher is not None:
            w_gen, w_hgen = watcher.current_gen()
        cached_meta = get_hot_repo_registry().get(canon_root, SLOT_WORLD_SNAP_META)
        if (
            isinstance(cached_meta, dict)
            and cached_meta.get("db_key") == db_key
            and cached_meta.get("git_head") == g_head
            and cached_meta.get("repo_fp") == r_fp
            and sdb.is_file()
        ):
            sec_h = cached_meta.get("section_hashes")
            if isinstance(sec_h, dict):
                incoming = {
                    "summary_md": s_md_in,
                    "top_hubs_json": top_hubs_j_in,
                    "recipes_json": recipes_j_in,
                    "tests_for_json": tests_for_j_in,
                    "modules_json": modules_j_in,
                    "invariants_json": invariants_j_in,
                }
                all_unchanged = True
                for fld, val in incoming.items():
                    if val:
                        hv = hashlib.sha1(val.encode("utf-8", errors="replace")).hexdigest()[:16]
                        if sec_h.get(fld) != hv:
                            all_unchanged = False
                            break
                if all_unchanged:
                    return True

    try:
        con = open_sqlite_wal(sdb, init_wal=True, timeout=5.0)
        try:
            ensure_ace_state_schema(con)
            existing = con.execute(
                "SELECT repo_root, git_head, repo_fp, summary_md, top_hubs_json, recipes_json, "
                "       tests_for_json, modules_json, invariants_json "
                "FROM repo_world_snapshots WHERE repo_id=?",
                (repo_id,),
            ).fetchone()

            if existing is not None:
                ex_root, ex_head, ex_fp, ex_md, ex_hubs, ex_rec, ex_tf, ex_mod, ex_inv = existing
                final_md = s_md_in if s_md_in else str(ex_md or "")
                final_hubs = top_hubs_j_in if top_hubs_j_in else (str(ex_hubs or "[]") if ex_hubs else "[]")
                final_rec = recipes_j_in if recipes_j_in else (str(ex_rec or "[]") if ex_rec else "[]")
                final_tf = tests_for_j_in if tests_for_j_in else (str(ex_tf or "{}") if ex_tf else "{}")
                final_mod = modules_j_in if modules_j_in else (str(ex_mod or "[]") if ex_mod else "[]")
                final_inv = invariants_j_in if invariants_j_in else (str(ex_inv or "[]") if ex_inv else "[]")

                unchanged = (
                    str(ex_root or "") == canon_root
                    and str(ex_head or "") == g_head
                    and str(ex_fp or "") == r_fp
                    and str(ex_md or "") == final_md
                    and str(ex_hubs or "[]") == final_hubs
                    and str(ex_rec or "[]") == final_rec
                    and str(ex_tf or "{}") == final_tf
                    and str(ex_mod or "[]") == final_mod
                    and str(ex_inv or "[]") == final_inv
                )
            else:
                final_md = s_md_in
                final_hubs = top_hubs_j_in or "[]"
                final_rec = recipes_j_in or "[]"
                final_tf = tests_for_j_in or "{}"
                final_mod = modules_j_in or "[]"
                final_inv = invariants_j_in or "[]"
                unchanged = False

            if not unchanged:
                now_ts = time.time()
                sqlite_write_immediate(
                    con,
                    sdb,
                    lambda: con.execute(
                        "INSERT INTO repo_world_snapshots("
                        "  repo_id, repo_root, git_head, repo_fp, summary_md, "
                        "  top_hubs_json, recipes_json, tests_for_json, modules_json, invariants_json, updated_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(repo_id) DO UPDATE SET "
                        "  repo_root=excluded.repo_root, "
                        "  git_head=excluded.git_head, "
                        "  repo_fp=excluded.repo_fp, "
                        "  summary_md=excluded.summary_md, "
                        "  top_hubs_json=excluded.top_hubs_json, "
                        "  recipes_json=excluded.recipes_json, "
                        "  tests_for_json=excluded.tests_for_json, "
                        "  modules_json=excluded.modules_json, "
                        "  invariants_json=excluded.invariants_json, "
                        "  updated_at=excluded.updated_at",
                        (
                            repo_id,
                            canon_root,
                            g_head,
                            r_fp,
                            final_md,
                            final_hubs,
                            final_rec,
                            final_tf,
                            final_mod,
                            final_inv,
                            now_ts,
                        ),
                    ),
                )

            if can_pin:
                sec_hashes = {
                    k: hashlib.sha1(v.encode("utf-8", errors="replace")).hexdigest()[:16]
                    for k, v in (
                        ("summary_md", final_md),
                        ("top_hubs_json", final_hubs),
                        ("recipes_json", final_rec),
                        ("tests_for_json", final_tf),
                        ("modules_json", final_mod),
                        ("invariants_json", final_inv),
                    )
                }
                get_hot_repo_registry().set(
                    canon_root,
                    SLOT_WORLD_SNAP_META,
                    {
                        "watch_gen": w_gen,
                        "head_gen": w_hgen,
                        "git_head": g_head,
                        "repo_fp": r_fp,
                        "db_key": db_key,
                        "section_hashes": sec_hashes,
                        "source_action": str(source_action or ""),
                    },
                )
            return True
        finally:
            con.close()
    except Exception:
        return False


def _json_loads_safe(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, type(default)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


def _format_hub_line(hub: Any) -> str:
    if isinstance(hub, dict):
        p = str(hub.get("rel_path") or hub.get("path") or hub.get("name") or hub.get("symbol") or "").strip()
        pr = hub.get("pagerank", hub.get("score"))
        indeg = hub.get("in_deg", hub.get("in_degree"))
        extra: list[str] = []
        if pr is not None:
            try:
                extra.append(f"pr={float(pr):.2f}")
            except Exception:
                pass
        if indeg is not None:
            extra.append(f"in={indeg}")
        suffix = f" ({', '.join(extra)})" if extra else ""
        return f"- {p}{suffix}" if p else ""
    s = str(hub or "").strip()
    return f"- {s}" if s else ""


def _format_module_line(mod: Any) -> str:
    if isinstance(mod, dict):
        nm = str(mod.get("name") or mod.get("path") or mod.get("root") or "").strip()
        fc = mod.get("files", mod.get("file_count"))
        eps = mod.get("entrypoints") or mod.get("top_hubs") or []
        parts: list[str] = []
        if fc is not None:
            parts.append(f"{fc}f")
        if isinstance(eps, list) and eps:
            ep_s = ", ".join(str(x) for x in eps[:3])
            parts.append(f"key: {ep_s}")
        meta_s = f" ({'; '.join(parts)})" if parts else ""
        return f"- {nm}{meta_s}" if nm else ""
    s = str(mod or "").strip()
    return f"- {s}" if s else ""


def query_world_model(
    repo_root: str | Path,
    query: str = "",
    max_bytes: int = 9_200,
    *,
    state_db_path: str | Path | None = None,
    contract_cache: Any = None,
    pool: "BufferedAceStatePool | None" = None,
) -> dict[str, Any]:
    """Query & validate Repo World Model 2.0 with task-scoped ranking and per-symbol SHA-256 freshness.

    Strictly clamps `rendered_md` to `<= max_bytes` UTF-8 bytes (0 `@h:xx` spills).
    """
    repo_id, canon_root = ace_repo_id(repo_root)
    cur_head = read_git_head_fast(canon_root, short=True)
    cur_fp, _ = get_fast_repo_fingerprint(canon_root, skip_fn=should_skip_dir)
    budget = max(128, int(max_bytes or 9_200))

    sdb = Path(state_db_path) if state_db_path is not None else (pool.db_path if pool is not None else ACE_STATE_DB)

    found_snap = False
    stored_head = ""
    stored_fp = ""
    summary_md = ""
    top_hubs: list[Any] = []
    recipes: list[str] = []
    tests_for: dict[str, list[str]] = {}
    modules: list[dict[str, Any]] = []
    snap_invariants: list[dict[str, Any]] = []
    updated_at = 0.0
    rk_invariants: list[dict[str, Any]] = []
    mutations: dict[str, int] = {}

    if pool is not None and not getattr(pool, "_closed", True):
        try:
            mutations = pool.get_mutations_snapshot()
        except Exception:
            mutations = {}

    if sdb.is_file():
        con: sqlite3.Connection | None = None
        try:
            uri = "file:" + quote(str(sdb.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=3.0, isolation_level=None, check_same_thread=False)
            con.execute("PRAGMA busy_timeout=3000")

            if not mutations:
                try:
                    mutations = {
                        str(r[0]): int(r[1])
                        for r in con.execute("SELECT norm_path, mutated_at_ns FROM file_mutations").fetchall()
                    }
                except sqlite3.OperationalError:
                    mutations = {}

            rws_cols = {r[1] for r in con.execute("PRAGMA table_info(repo_world_snapshots)").fetchall()}
            if rws_cols:
                fp_col = "repo_fp" if "repo_fp" in rws_cols else "''"
                tf_col = "tests_for_json" if "tests_for_json" in rws_cols else "'{}'"
                mod_col = "modules_json" if "modules_json" in rws_cols else "'[]'"
                inv_col = "invariants_json" if "invariants_json" in rws_cols else "'[]'"
                row = con.execute(
                    f"SELECT git_head, {fp_col}, summary_md, top_hubs_json, recipes_json, "
                    f"       {tf_col}, {mod_col}, {inv_col}, updated_at "
                    f"FROM repo_world_snapshots WHERE repo_id=?",
                    (repo_id,),
                ).fetchone()
                if row is not None:
                    found_snap = True
                    stored_head = str(row[0] or "").strip().lower()[:12]
                    stored_fp = str(row[1] or "").strip()
                    summary_md = str(row[2] or "")
                    top_hubs = _json_loads_safe(row[3], [])
                    recipes = [str(x) for x in _json_loads_safe(row[4], []) if str(x or "").strip()]
                    raw_tf = _json_loads_safe(row[5], {})
                    tests_for = {
                        str(k): ([str(t) for t in v] if isinstance(v, list) else [str(v)])
                        for k, v in raw_tf.items()
                        if str(k or "").strip()
                    }
                    modules = [m for m in _json_loads_safe(row[6], []) if isinstance(m, dict)]
                    snap_invariants = [iv for iv in _json_loads_safe(row[7], []) if isinstance(iv, dict)]
                    updated_at = float(row[8] or 0.0)

            rk_cols = {r[1] for r in con.execute("PRAGMA table_info(repo_knowledge)").fetchall()}
            if rk_cols:
                rk_rows = con.execute(
                    "SELECT id, key, kind, value, git_sha, verified_at "
                    "FROM repo_knowledge WHERE repo_id=? ORDER BY verified_at DESC LIMIT 80",
                    (repo_id,),
                ).fetchall()
                if rk_rows:
                    rka_cols = {r[1] for r in con.execute("PRAGMA table_info(repo_knowledge_anchors)").fetchall()}
                    sha256_col = "COALESCE(body_sha256, '')" if "body_sha256" in rka_cols else "''"
                    eids = [int(r[0]) for r in rk_rows]
                    anc_map: dict[int, list[dict[str, Any]]] = {}
                    for idx0 in range(0, len(eids), 400):
                        chunk = eids[idx0 : idx0 + 400]
                        qm = ",".join("?" for _ in chunk)
                        arows = con.execute(
                            f"SELECT entry_id, rel_path, norm_path, symbol_name, body_sha1, {sha256_col}, "
                            f"       file_mtime_ns, file_size "
                            f"FROM repo_knowledge_anchors WHERE entry_id IN ({qm})",
                            chunk,
                        ).fetchall()
                        for ar in arows:
                            anc_map.setdefault(int(ar[0]), []).append(
                                {
                                    "rel_path": str(ar[1] or ""),
                                    "norm_path": str(ar[2] or ""),
                                    "symbol_name": str(ar[3] or ""),
                                    "body_sha1": str(ar[4] or ""),
                                    "body_sha256": str(ar[5] or ""),
                                    "file_mtime_ns": int(ar[6] or 0),
                                    "file_size": int(ar[7] if ar[7] is not None else -1),
                                }
                            )
                    for r in rk_rows:
                        eid = int(r[0])
                        rk_invariants.append(
                            {
                                "entry_id": eid,
                                "key": str(r[1] or ""),
                                "kind": str(r[2] or "invariant"),
                                "value": str(r[3] or ""),
                                "git_sha": str(r[4] or ""),
                                "verified_at": float(r[5] or 0.0),
                                "anchors": anc_map.get(eid, []),
                                "source": "repo_knowledge",
                            }
                        )
        except Exception:
            pass
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass

    head_ok = (stored_head == cur_head)
    fp_ok = bool(stored_fp) and (stored_fp == cur_fp)
    fresh = bool(found_snap) and head_ok and fp_ok

    # Merge & verify invariants (snapshot invariants_json + repo_knowledge_anchors)
    combined_invs: list[dict[str, Any]] = []
    seen_inv_keys: set[str] = set()

    for raw_iv in list(rk_invariants) + list(snap_invariants):
        iv = dict(raw_iv)
        k_str = str(iv.get("key") or "").strip()
        dedup_k = k_str.lower() if k_str else hashlib.sha1(
            json.dumps(iv, sort_keys=True, default=str).encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        if dedup_k in seen_inv_keys:
            continue
        seen_inv_keys.add(dedup_k)

        anchors = iv.get("anchors")
        if not isinstance(anchors, list) or not anchors:
            rel_p = str(iv.get("rel_path") or iv.get("file") or "").strip()
            sym = str(iv.get("symbol_name") or iv.get("symbol") or "").strip()
            if rel_p:
                anchors = [
                    {
                        "rel_path": rel_p,
                        "norm_path": str(iv.get("norm_path") or ""),
                        "symbol_name": sym,
                        "body_sha256": str(iv.get("body_sha256") or ""),
                        "body_sha1": str(iv.get("body_sha1") or ""),
                        "file_mtime_ns": int(iv.get("file_mtime_ns") or 0),
                        "file_size": int(iv.get("file_size") if iv.get("file_size") is not None else -1),
                    }
                ]
            else:
                anchors = []

        ver_ns = int(float(iv.get("verified_at") or updated_at or 0.0) * 1e9)
        stale_reasons: list[str] = []
        anchor_labels: list[str] = []
        for anc in anchors:
            if not isinstance(anc, dict):
                continue
            rp = str(anc.get("rel_path") or "").strip()
            np_s = str(anc.get("norm_path") or "").strip()
            sn = str(anc.get("symbol_name") or "").strip()
            if rp:
                anchor_labels.append(f"{rp}::{sn}" if sn else rp)
            ok_anc, reason = _verify_single_anchor(
                canon_root,
                rp,
                np_s,
                sn,
                str(anc.get("body_sha256") or ""),
                str(anc.get("body_sha1") or ""),
                int(anc.get("file_mtime_ns") or 0),
                int(anc.get("file_size") if anc.get("file_size") is not None else -1),
                mutations=mutations,
                verified_at_ns=ver_ns,
                contract_cache=contract_cache,
            )
            if not ok_anc and reason:
                stale_reasons.append(reason)

        iv["anchors"] = anchors
        iv["anchor_labels"] = anchor_labels
        iv["fresh"] = len(stale_reasons) == 0
        iv["stale"] = len(stale_reasons) > 0
        iv["stale_reasons"] = stale_reasons
        combined_invs.append(iv)

    # Relevance ranking when query is provided
    q_str = str(query or "").strip()
    q_low = q_str.lower()
    q_tokens = _tokenize_world_query(q_str)

    ranked_hubs = list(top_hubs)
    ranked_modules = list(modules)
    ranked_tests_for = dict(tests_for)
    ranked_recipes = list(recipes)
    ranked_invariants = list(combined_invs)

    if q_tokens:
        hub_scored = [
            (_score_world_text(json.dumps(h, ensure_ascii=False) if isinstance(h, dict) else str(h), q_tokens, q_low), i, h)
            for i, h in enumerate(top_hubs)
        ]
        hub_scored.sort(key=lambda x: (-x[0], x[1]))
        matched_hubs = [h for sc, _, h in hub_scored if sc > 0.0]
        ranked_hubs = matched_hubs if matched_hubs else [h for _, _, h in hub_scored[:5]]

        mod_scored = [
            (_score_world_text(json.dumps(m, ensure_ascii=False), q_tokens, q_low), i, m)
            for i, m in enumerate(modules)
        ]
        mod_scored.sort(key=lambda x: (-x[0], x[1]))
        matched_mods = [m for sc, _, m in mod_scored if sc > 0.0]
        ranked_modules = matched_mods if matched_mods else [m for _, _, m in mod_scored[:5]]

        tf_scored = [
            (_score_world_text(f"{k} {' '.join(v)}", q_tokens, q_low), i, k, v)
            for i, (k, v) in enumerate(tests_for.items())
        ]
        tf_scored.sort(key=lambda x: (-x[0], x[1]))
        matched_tf = [(k, v) for sc, _, k, v in tf_scored if sc > 0.0]
        ranked_tests_for = dict(matched_tf if matched_tf else [(k, v) for _, _, k, v in tf_scored[:5]])

        rec_scored = [(_score_world_text(r, q_tokens, q_low), i, r) for i, r in enumerate(recipes)]
        rec_scored.sort(key=lambda x: (-x[0], x[1]))
        matched_rec = [r for sc, _, r in rec_scored if sc > 0.0]
        ranked_recipes = matched_rec if matched_rec else [r for _, _, r in rec_scored[:4]]

        inv_scored: list[tuple[float, int, dict[str, Any]]] = []
        for i, iv in enumerate(combined_invs):
            hay = " ".join(
                [
                    str(iv.get("key") or ""),
                    str(iv.get("kind") or ""),
                    str(iv.get("value") or ""),
                    " ".join(iv.get("anchor_labels") or []),
                ]
            )
            base_sc = _score_world_text(hay, q_tokens, q_low)
            kind_w = _WORLD_KIND_PRIOR.get(str(iv.get("kind") or "invariant").lower(), 1.0)
            fresh_w = 1.0 if iv.get("fresh", True) else 0.35
            final_sc = base_sc * kind_w * fresh_w
            iv["relevance_score"] = round(final_sc, 4)
            inv_scored.append((final_sc, i, iv))
        inv_scored.sort(key=lambda x: (-x[0], x[1]))
        matched_invs = [iv for sc, _, iv in inv_scored if sc > 0.0]
        ranked_invariants = matched_invs if matched_invs else [iv for _, _, iv in inv_scored[:6]]
    else:
        ranked_invariants.sort(
            key=lambda iv: (
                -(1.0 if iv.get("fresh", True) else 0.35)
                * _WORLD_KIND_PRIOR.get(str(iv.get("kind") or "invariant").lower(), 1.0),
                -float(iv.get("verified_at") or 0.0),
            )
        )

    # Render compact markdown strictly within `budget` UTF-8 bytes (0 @h:xx spills)
    root_label = os.path.basename(canon_root) or canon_root
    out_lines: list[str] = [
        f"=== ACE REPO WORLD KNOWLEDGE (repo={repo_id}, root={root_label}, head={cur_head or '-'}) ==="
    ]
    if found_snap:
        if fresh:
            out_lines.append(f"--- Validated Repo World Snapshot [FRESH head={cur_head or '-'}] ---")
        else:
            out_lines.append(
                f"--- Repo World Snapshot [WORLD_DRIFT: head {stored_head or '-'}->{cur_head or '-'}; "
                "run mcp_ace_graph(action='manifest') to refresh] ---"
            )
    else:
        out_lines.append("--- Repo World Snapshot [NOT_INDEXED; run mcp_ace_graph(action='manifest') to build] ---")

    used_b = sum(len(ln.encode("utf-8", errors="replace")) + 1 for ln in out_lines)

    def _try_append(line: str) -> bool:
        nonlocal used_b
        lb = len(line.encode("utf-8", errors="replace")) + 1
        if used_b + lb > budget:
            return False
        out_lines.append(line)
        used_b += lb
        return True

    if summary_md and used_b < budget - 160:
        sum_cap = min(
            2_600 if fresh else 1_200,
            int(budget * (0.30 if q_tokens else 0.45)),
            max(0, budget - used_b - 120),
        )
        if sum_cap >= 80:
            clipped_sum = _truncate_utf8_head(summary_md, sum_cap, prefer_newline=True)
            if clipped_sum:
                _try_append(clipped_sum)

    if ranked_invariants and used_b < budget - 100:
        if _try_append(f"--- Anchored Invariants ({len(ranked_invariants)}) ---"):
            for iv in ranked_invariants[:15]:
                k_s = str(iv.get("key") or "inv")
                knd_s = str(iv.get("kind") or "invariant")
                val_s = re.sub(r"\s+", " ", str(iv.get("value") or "")).strip()
                ancs_l = iv.get("anchor_labels") or []
                anc_tag = f" ({', '.join(ancs_l[:3])})" if ancs_l else ""
                st_reasons = iv.get("stale_reasons") or []
                st_tag = f" [STALE: {', '.join(st_reasons[:2])}]" if st_reasons else " [FRESH]"
                line = f"- [{knd_s}] {k_s}{st_tag}{anc_tag}: {val_s}"
                if not _try_append(line):
                    break

    if ranked_modules and used_b < budget - 90:
        if _try_append(f"--- Modules ({len(ranked_modules)}) ---"):
            for mod in ranked_modules[:8]:
                ln = _format_module_line(mod)
                if ln and not _try_append(ln):
                    break

    if ranked_hubs and used_b < budget - 90:
        if _try_append(f"--- Top Hubs ({len(ranked_hubs)}) ---"):
            for hub in ranked_hubs[:8]:
                ln = _format_hub_line(hub)
                if ln and not _try_append(ln):
                    break

    if ranked_tests_for and used_b < budget - 90:
        if _try_append(f"--- Tests Map ({len(ranked_tests_for)}) ---"):
            for src_k, t_list in list(ranked_tests_for.items())[:8]:
                ln = f"- {src_k} -> {', '.join(t_list[:3])}"
                if not _try_append(ln):
                    break

    if ranked_recipes and used_b < budget - 80:
        if _try_append(f"--- Recipes ({len(ranked_recipes)}) ---"):
            for rec in ranked_recipes[:6]:
                if not _try_append(f"- {rec}"):
                    break

    rendered_md = "\n".join(out_lines)
    if len(rendered_md.encode("utf-8", errors="replace")) > budget:
        rendered_md = _truncate_utf8_head(rendered_md, budget, prefer_newline=True)

    return {
        "found": found_snap or bool(rk_invariants),
        "snapshot_found": found_snap,
        "fresh": fresh,
        "repo_id": repo_id,
        "repo_root": canon_root,
        "git_head": cur_head,
        "stored_git_head": stored_head,
        "repo_fp": cur_fp,
        "stored_repo_fp": stored_fp,
        "summary_md": summary_md,
        "top_hubs": ranked_hubs,
        "recipes": ranked_recipes,
        "tests_for": ranked_tests_for,
        "modules": ranked_modules,
        "invariants": ranked_invariants,
        "rendered_md": rendered_md,
        "updated_at": updated_at,
    }


def get_repo_world_snapshot(
    repo_root: str | Path,
    *,
    validate: bool = True,
    state_db_path: str | Path | None = None,
    contract_cache: Any = None,
    pool: "BufferedAceStatePool | None" = None,
) -> dict[str, Any] | None:
    """Read and optionally validate the canonical Repo World Model 2.0 snapshot (returns None if absent)."""
    res = query_world_model(
        repo_root,
        query="",
        max_bytes=9_200,
        state_db_path=state_db_path,
        contract_cache=contract_cache,
        pool=pool,
    )
    if not res.get("snapshot_found"):
        return None
    if not validate:
        res["fresh"] = True
    # Preserve legacy ace_graph field aliases alongside v0.1.4 canonical fields
    res["current_git_head"] = res["git_head"]
    res["current_repo_fp"] = res["repo_fp"]
    return res


def _sqlite_db_cache_key(con: sqlite3.Connection) -> str:
    """Return canonical file path key for main SQLite DB, or '' for in-memory DBs."""
    try:
        for _seq, name, db_file in con.execute("PRAGMA database_list").fetchall():
            if name == "main" and db_file:
                return norm_path_key(db_file)
    except Exception:
        pass
    return ""


def _migrate_handles_schema(con: sqlite3.Connection) -> set[str]:
    """Ensure all ace_handles columns & indexes exist (bidirectional interop with ace_vm)."""
    cols = {r[1] for r in con.execute("PRAGMA table_info(ace_handles)").fetchall()}
    migrations = (
        ("root_cid", "TEXT NOT NULL DEFAULT ''"),
        ("kind", "TEXT NOT NULL DEFAULT 'spill'"),
        ("label", "TEXT NOT NULL DEFAULT ''"),
        ("content", "TEXT NOT NULL DEFAULT ''"),
        ("byte_len", "INTEGER NOT NULL DEFAULT 0"),
        ("line_count", "INTEGER NOT NULL DEFAULT 0"),
        ("sha1", "TEXT NOT NULL DEFAULT ''"),
        ("created_at", "REAL NOT NULL DEFAULT 0"),
        ("last_used_at", "REAL NOT NULL DEFAULT 0"),
    )
    for col_name, col_def in migrations:
        if col_name not in cols:
            con.execute(f"ALTER TABLE ace_handles ADD COLUMN {col_name} {col_def}")
            cols.add(col_name)
    con.execute("CREATE INDEX IF NOT EXISTS idx_handles_root ON ace_handles(root_cid, last_used_at DESC)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_handles_dedup ON ace_handles(root_cid, kind, sha1)")
    return cols


def _ensure_handles_table(con: sqlite3.Connection) -> set[str]:
    """Idempotently ensure ace_handles exists (runs DDL only once per DB path per process)."""
    db_key = _sqlite_db_cache_key(con)
    if db_key:
        with _HANDLES_SCHEMA_LOCK:
            if db_key in _HANDLES_SCHEMA_READY:
                cached = _HANDLES_SCHEMA_COLS.get(db_key)
                if cached is not None:
                    return set(cached)
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS ace_handles (
            handle_id TEXT PRIMARY KEY,
            root_cid TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'spill',
            label TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL DEFAULT '',
            byte_len INTEGER NOT NULL DEFAULT 0,
            line_count INTEGER NOT NULL DEFAULT 0,
            sha1 TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL DEFAULT 0,
            last_used_at REAL NOT NULL DEFAULT 0
        )
        """
    )
    cols = _migrate_handles_schema(con)
    if db_key:
        with _HANDLES_SCHEMA_LOCK:
            _HANDLES_SCHEMA_READY.add(db_key)
            _HANDLES_SCHEMA_COLS[db_key] = set(cols)
    return cols


def _truncate_utf8_head(text: str, max_bytes: int, prefer_newline: bool = False) -> str:
    """Truncate text preserving HEAD so len(out.encode('utf-8')) <= max_bytes strictly."""
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return raw.decode("utf-8")
    cut = raw[:max_bytes]
    if prefer_newline:
        nl = cut.rfind(b"\n")
        if nl >= int(max_bytes * 0.65):
            cut = cut[:nl]
    return cut.decode("utf-8", errors="ignore")


def store_handle(
    con: sqlite3.Connection,
    root_cid: str,
    content: str,
    kind: str = "spill",
    label: str = "",
    handle_id: str | None = None,
    max_handles: int = DEFAULT_MAX_HANDLES,
    max_total_bytes: int = DEFAULT_MAX_HANDLES_BYTES,
) -> dict[str, Any]:
    """Persist content in ace_handles (@h:01, @h:02... or custom vm_heap:<key>) with dedup & LRU eviction."""
    rcid = str(root_cid or "default")
    body = "" if content is None else str(content)
    knd = str(kind or "spill").strip() or "spill"
    lbl = str(label or "")[:240]
    raw_bytes = body.encode("utf-8", errors="replace")
    byte_len = len(raw_bytes)
    line_count = len(body.splitlines())
    sha1 = hashlib.sha1(raw_bytes).hexdigest()
    now = time.time()

    own_tx = not con.in_transaction
    evicted_count = 0
    if own_tx:
        con.execute("BEGIN IMMEDIATE")
    try:
        cols = _ensure_handles_table(con)
        has_payload_json = "payload_json" in cols
        has_size_bytes = "size_bytes" in cols
        has_updated_at = "updated_at" in cols
        has_key_name = "key_name" in cols

        # Deduplicate identical sha1 within same root_cid for kind='spill' when auto-assigning handle_id
        if handle_id is None and knd == "spill":
            existing = con.execute(
                "SELECT handle_id, byte_len, line_count, label, created_at "
                "FROM ace_handles WHERE root_cid=? AND kind='spill' AND sha1=? LIMIT 1",
                (rcid, sha1),
            ).fetchone()
            if existing is not None:
                ex_id, ex_bl, ex_lc, ex_lbl, ex_created = existing
                new_lbl = ex_lbl or lbl
                if has_updated_at:
                    con.execute(
                        "UPDATE ace_handles SET last_used_at=?, updated_at=?, label=? WHERE handle_id=?",
                        (now, now, new_lbl, ex_id),
                    )
                else:
                    con.execute(
                        "UPDATE ace_handles SET last_used_at=?, label=? WHERE handle_id=?",
                        (now, new_lbl, ex_id),
                    )
                if own_tx:
                    con.execute("COMMIT")
                return {
                    "handle_id": str(ex_id),
                    "root_cid": rcid,
                    "kind": knd,
                    "label": str(new_lbl),
                    "byte_len": int(ex_bl),
                    "line_count": int(ex_lc),
                    "sha1": sha1,
                    "deduped": True,
                    "evicted": 0,
                    "created_at": float(ex_created),
                    "last_used_at": now,
                }

        def _insert_or_upsert(target_hid: str, upsert: bool) -> None:
            ins_cols = ["handle_id", "root_cid", "kind", "label", "content", "byte_len", "line_count", "sha1", "created_at", "last_used_at"]
            ins_vals: list[Any] = [target_hid, rcid, knd, lbl, body, byte_len, line_count, sha1, now, now]
            if has_payload_json:
                ins_cols.append("payload_json")
                ins_vals.append(body)
            if has_size_bytes:
                ins_cols.append("size_bytes")
                ins_vals.append(byte_len)
            if has_updated_at:
                ins_cols.append("updated_at")
                ins_vals.append(now)
            if has_key_name:
                ins_cols.append("key_name")
                ins_vals.append(lbl or target_hid)
            col_sql = ", ".join(ins_cols)
            q_sql = ", ".join("?" for _ in ins_cols)
            if upsert:
                upd_cols = [c for c in ins_cols if c not in ("handle_id", "created_at")]
                upd_sql = ", ".join(f"{c}=excluded.{c}" for c in upd_cols)
                con.execute(
                    f"INSERT INTO ace_handles({col_sql}) VALUES ({q_sql}) "
                    f"ON CONFLICT(handle_id) DO UPDATE SET {upd_sql}",
                    ins_vals,
                )
            else:
                con.execute(f"INSERT INTO ace_handles({col_sql}) VALUES ({q_sql})", ins_vals)

        if handle_id is not None and str(handle_id).strip():
            hid = str(handle_id).strip()
            _insert_or_upsert(hid, upsert=True)
        else:
            existing_ids = [
                r[0]
                for r in con.execute("SELECT handle_id FROM ace_handles WHERE handle_id LIKE '@h:%'").fetchall()
            ]
            max_n = 0
            for eid in existing_ids:
                m = _HANDLE_AUTO_RE.match(str(eid))
                if m:
                    n = int(m.group(1))
                    if n > max_n:
                        max_n = n
            next_n = max_n + 1
            hid = ""
            for _ in range(16):
                cand = f"@h:{next_n:02d}"
                try:
                    _insert_or_upsert(cand, upsert=False)
                    hid = cand
                    break
                except sqlite3.IntegrityError:
                    next_n += 1
            if not hid:
                raise RuntimeError("Failed to allocate unique @h:xx handle_id")

        # Enforce cap of max_handles (default 200) and max_total_bytes (default 25 MiB) via LRU eviction
        lru_expr = "MAX(last_used_at, COALESCE(updated_at, 0))" if has_updated_at else "last_used_at"
        sz_expr = "CASE WHEN byte_len > 0 THEN byte_len ELSE COALESCE(size_bytes, 0) END" if has_size_bytes else "byte_len"
        rows = con.execute(
            f"SELECT handle_id, {sz_expr} FROM ace_handles ORDER BY {lru_expr} DESC, created_at DESC"
        ).fetchall()
        kept = 1
        cum_bytes = byte_len
        to_evict: list[str] = []
        for rhid, rbl in rows:
            if rhid == hid:
                continue
            bl = int(rbl or 0)
            if kept + 1 > max_handles or (cum_bytes + bl > max_total_bytes and kept >= 1):
                to_evict.append(str(rhid))
            else:
                kept += 1
                cum_bytes += bl

        if to_evict:
            for ehid in to_evict:
                con.execute("DELETE FROM ace_handles WHERE handle_id=?", (ehid,))
            evicted_count = len(to_evict)

        if own_tx:
            con.execute("COMMIT")
    except Exception:
        if own_tx:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
        raise

    if own_tx and evicted_count > 0:
        maybe_incremental_vacuum(con, pages=200)

    return {
        "handle_id": hid,
        "root_cid": rcid,
        "kind": knd,
        "label": lbl,
        "byte_len": byte_len,
        "line_count": line_count,
        "sha1": sha1,
        "deduped": False,
        "evicted": evicted_count,
        "created_at": now,
        "last_used_at": now,
    }


def read_handle_slice(
    con: sqlite3.Connection,
    handle_id: str,
    start: int = 1,
    end: int | None = None,
    max_utf8_bytes: int = 9200,
) -> dict[str, Any] | None:
    """Fetch a 1-based line slice from ace_handles, updating last_used_at and respecting UTF-8 byte budget."""
    hid = str(handle_id or "").strip()
    if not hid:
        return None
    db_key = _sqlite_db_cache_key(con)
    try:
        cols: set[str] | None = None
        if db_key:
            with _HANDLES_SCHEMA_LOCK:
                if db_key in _HANDLES_SCHEMA_READY:
                    cached_c = _HANDLES_SCHEMA_COLS.get(db_key)
                    if cached_c is not None:
                        cols = set(cached_c)
        if cols is None:
            cols = {r[1] for r in con.execute("PRAGMA table_info(ace_handles)").fetchall()}
        if not cols:
            return None
        val_expr = (
            "CASE WHEN length(content) > 0 THEN content ELSE payload_json END"
            if ("content" in cols and "payload_json" in cols)
            else ("content" if "content" in cols else "payload_json")
        )
        lbl_expr = (
            "CASE WHEN length(label) > 0 THEN label ELSE key_name END"
            if ("label" in cols and "key_name" in cols)
            else ("label" if "label" in cols else ("key_name" if "key_name" in cols else "''"))
        )
        blen_expr = (
            "CASE WHEN byte_len > 0 THEN byte_len ELSE size_bytes END"
            if ("byte_len" in cols and "size_bytes" in cols)
            else ("byte_len" if "byte_len" in cols else ("size_bytes" if "size_bytes" in cols else "0"))
        )
        lcnt_expr = "line_count" if "line_count" in cols else "0"
        sha_expr = "sha1" if "sha1" in cols else "''"
        row = con.execute(
            f"SELECT handle_id, root_cid, kind, {lbl_expr}, {val_expr}, {blen_expr}, {lcnt_expr}, {sha_expr}, created_at "
            "FROM ace_handles WHERE handle_id=?",
            (hid,),
        ).fetchone()
    except sqlite3.OperationalError:
        if db_key:
            with _HANDLES_SCHEMA_LOCK:
                _HANDLES_SCHEMA_READY.discard(db_key)
                _HANDLES_SCHEMA_COLS.pop(db_key, None)
        return None
    if row is None:
        return None

    r_hid, r_rcid, r_kind, r_label, r_content, r_blen, r_lcnt, r_sha1, r_created = row
    now = time.time()
    own_tx = False
    try:
        own_tx = not con.in_transaction
        if own_tx:
            con.execute("BEGIN IMMEDIATE")
        if "last_used_at" in cols and "updated_at" in cols:
            con.execute("UPDATE ace_handles SET last_used_at=?, updated_at=? WHERE handle_id=?", (now, now, r_hid))
        elif "last_used_at" in cols:
            con.execute("UPDATE ace_handles SET last_used_at=? WHERE handle_id=?", (now, r_hid))
        elif "updated_at" in cols:
            con.execute("UPDATE ace_handles SET updated_at=? WHERE handle_id=?", (now, r_hid))
        if own_tx:
            con.execute("COMMIT")
    except Exception:
        if own_tx:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass

    content_str = "" if r_content is None else str(r_content)
    all_lines = content_str.splitlines()
    total_lines = len(all_lines)
    total_bytes = int(r_blen or 0) or len(content_str.encode("utf-8", errors="replace"))
    budget = max(256, int(max_utf8_bytes))
    req_start = max(1, int(start or 1))
    if total_lines == 0 or req_start > total_lines:
        return {
            "handle_id": str(r_hid),
            "root_cid": str(r_rcid),
            "kind": str(r_kind),
            "label": str(r_label or ""),
            "total_lines": total_lines,
            "total_bytes": total_bytes,
            "sha1": str(r_sha1 or ""),
            "start": req_start,
            "end": max(0, req_start - 1),
            "truncated_by_bytes": False,
            "has_more": False,
            "next_start": None,
            "utf8_bytes": 0,
            "text": "",
        }

    req_end = min(total_lines, int(end)) if end is not None else total_lines
    if req_end < req_start:
        req_end = req_start

    buf: list[str] = []
    used_bytes = 0
    actual_end = req_start - 1
    truncated_by_bytes = False
    clamp_suffix = " ...[line clamped]"
    clamp_suffix_b = len(clamp_suffix.encode("utf-8"))

    for ln_no in range(req_start, req_end + 1):
        line_str = f"{ln_no}: {all_lines[ln_no - 1]}"
        line_b = len(line_str.encode("utf-8", errors="replace"))
        sep_b = 1 if buf else 0
        if used_bytes + sep_b + line_b > budget:
            if not buf:
                avail = max(32, budget - clamp_suffix_b)
                clamped = _truncate_utf8_head(line_str, avail, prefer_newline=False) + clamp_suffix
                buf.append(clamped)
                used_bytes = len(clamped.encode("utf-8", errors="replace"))
                actual_end = ln_no
            truncated_by_bytes = True
            break
        buf.append(line_str)
        used_bytes += sep_b + line_b
        actual_end = ln_no

    out_text = "\n".join(buf)
    has_more = actual_end < total_lines
    return {
        "handle_id": str(r_hid),
        "root_cid": str(r_rcid),
        "kind": str(r_kind),
        "label": str(r_label or ""),
        "total_lines": total_lines,
        "total_bytes": total_bytes,
        "sha1": str(r_sha1 or ""),
        "start": req_start,
        "end": actual_end,
        "truncated_by_bytes": truncated_by_bytes,
        "has_more": has_more,
        "next_start": (actual_end + 1) if has_more else None,
        "utf8_bytes": len(out_text.encode("utf-8", errors="replace")),
        "text": out_text,
    }


def clamp_utf8_bytes(
    text: str,
    max_bytes: int = MAX_MCP_UTF8_BYTES,
    spill_fn: Callable[..., Any] | None = None,
    label: str = "",
) -> str:
    """Strictly clamp text to <= max_bytes UTF-8 bytes preserving HEAD.

    Only triggers when len(text.encode('utf-8')) > max_bytes (never splits normal <=9.6 KB reads).
    When spill_fn is provided, persists full verbatim text to @h:xx and appends a 1-line pointer.
    """
    if text is None:
        return ""
    s = str(text)
    limit = max(0, int(max_bytes))
    raw = s.encode("utf-8", errors="replace")
    if len(raw) <= limit:
        return s
    if limit == 0:
        return ""

    total_lines = len(s.splitlines())
    kb_str = f"{len(raw) / 1024.0:.1f}"

    hid: str | None = None
    if spill_fn is not None:
        try:
            try:
                spilled = spill_fn(s, label)
            except TypeError:
                spilled = spill_fn(s)
            if isinstance(spilled, dict) and spilled.get("handle_id"):
                hid = str(spilled["handle_id"])
            elif isinstance(spilled, str) and spilled.strip():
                hid = spilled.strip()
        except Exception:
            hid = None

    def _make_pointer(next_start: int, next_end: int) -> str:
        if hid:
            return (
                f"\n... [truncated at {limit}B; full {total_lines} lines / {kb_str} KB saved to {hid}"
                f" -> mcp_ace_read(path='{hid}', start={next_start}, end={next_end}) or H.get('{hid}')]"
            )
        return f"\n... [truncated at {limit}B; full {total_lines} lines / {kb_str} KB; narrow request for more]"

    # Reserve worst-case pointer bytes (using max-digit total_lines) so head + pointer <= limit strictly
    worst_ptr = _make_pointer(max(1, total_lines), max(1, total_lines))
    worst_ptr_b = len(worst_ptr.encode("utf-8"))
    if worst_ptr_b >= limit:
        return _truncate_utf8_head(worst_ptr.lstrip("\n"), limit, prefer_newline=False)

    head_budget = limit - worst_ptr_b
    head = _truncate_utf8_head(s, head_budget, prefer_newline=True)
    kept_lines = len(head.splitlines())
    next_start = min(max(1, total_lines), kept_lines + 1) if total_lines > 0 else 1
    next_end = min(max(1, total_lines), next_start + 119) if total_lines > 0 else 1
    pointer = _make_pointer(next_start, next_end)
    ptr_b = len(pointer.encode("utf-8"))

    # Final invariant guard: guarantee len((head + pointer).encode('utf-8')) <= limit
    head_b = len(head.encode("utf-8", errors="replace"))
    if head_b + ptr_b > limit:
        head = _truncate_utf8_head(head, max(0, limit - ptr_b), prefer_newline=False)
    return head + pointer


# ---------------------------------------------------------------------------
# BufferedAceStatePool — Lock-Free WAL Readers + Batched seen_files
# ---------------------------------------------------------------------------
_STATE_POOLS_LOCK = threading.Lock()
_STATE_POOLS: dict[str, "BufferedAceStatePool"] = {}


def _atexit_flush_pool(pool_ref: "weakref.ReferenceType[BufferedAceStatePool]") -> None:
    pool = pool_ref()
    if pool is not None:
        try:
            pool.close()
        except Exception:
            pass


class BufferedAceStatePool:
    """Persistent thread-safe WAL pool + in-memory batched `seen_files` writer.

    Hardened invariants:
      - Single persistent WAL writer (`busy_timeout=5000` set BEFORE WAL/DDL,
        `synchronous=NORMAL`, `foreign_keys=ON`).
      - Thread-local read-only WAL connections tracking `PRAGMA data_version` STRICTLY per
        thread-local connection (`self._tls.data_ver` — NEVER shared across threads!).
      - Caches `file_mutations`, `memory_entries`, and `repo_knowledge_anchors` snapshots
        per thread-local reader with zero SQL queries on steady state.
      - `flush()` uses per-path locking + jittered `SQLITE_BUSY` retry, preserving the queued
        batch in `self._seen_buf` until `COMMIT` succeeds; rolls back explicitly on error.
      - Automatic `atexit` flush/close registered via weakref.
    """

    def __init__(
        self,
        db_path: str | Path | None = None,
        flush_interval_sec: float = 0.25,
        register_atexit: bool = True,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else ACE_STATE_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.flush_interval_sec = max(0.05, float(flush_interval_sec))
        self._tls = threading.local()
        self._ro_conns: dict[int, tuple[sqlite3.Connection, threading.RLock]] = {}
        self._conn_lock = threading.Lock()
        self._buf_lock = threading.Lock()
        self._seen_buf: collections.deque[tuple[Any, ...]] = collections.deque()
        self._writer_lock = threading.Lock()
        self._closed = False
        self._writer_con = self._make_conn(readonly=False)
        _key, path_lk = get_sqlite_path_lock(self.db_path)
        with path_lk:
            for attempt in range(25):
                try:
                    self._ensure_base_tables(self._writer_con)
                    break
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_busy_error(exc) and attempt < 24:
                        _sqlite_busy_sleep(attempt)
                        continue
                    raise
        self._stop_ev = threading.Event()
        self._flush_count = 0
        self._flushed_rows = 0
        self._refresh_count = 0

        self._flusher = threading.Thread(
            target=self._flush_loop,
            name="ace-seen-flusher",
            daemon=True,
        )
        self._flusher.start()
        if register_atexit:
            atexit.register(_atexit_flush_pool, weakref.ref(self))

    @staticmethod
    def _ensure_base_tables(con: sqlite3.Connection) -> None:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS seen_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_cid TEXT NOT NULL,
                norm_path TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                agent_cid TEXT NOT NULL DEFAULT '',
                mode TEXT NOT NULL DEFAULT 'outline',
                range_str TEXT NOT NULL DEFAULT '',
                ts REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_seen_files_path ON seen_files(norm_path, ts);
            CREATE INDEX IF NOT EXISTS idx_seen_files_root ON seen_files(root_cid, ts);
            CREATE TABLE IF NOT EXISTS file_mutations (
                norm_path TEXT PRIMARY KEY,
                mutated_at_ns INTEGER NOT NULL,
                cid TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_fm_ns ON file_mutations(mutated_at_ns DESC);
            CREATE TABLE IF NOT EXISTS memory_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_cid TEXT NOT NULL,
                key TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'fact',
                value TEXT NOT NULL,
                files_json TEXT NOT NULL DEFAULT '[]',
                agent_cid TEXT NOT NULL DEFAULT '',
                agent_name TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(root_cid, key)
            );
            """
        )
        ensure_ace_state_schema(con)

    def _make_conn(self, readonly: bool = True) -> sqlite3.Connection:
        if readonly:
            uri = "file:" + quote(str(self.db_path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA temp_store=MEMORY")
            return con

        con = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
        try:
            # Always configure busy_timeout BEFORE switching journal_mode to WAL.
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA synchronous=NORMAL")
            con.execute("PRAGMA temp_store=MEMORY")
            _key, path_lk = get_sqlite_path_lock(self.db_path)
            with path_lk:
                for attempt in range(25):
                    try:
                        cur = con.execute("PRAGMA journal_mode").fetchone()
                        if not cur or str(cur[0]).lower() != "wal":
                            con.execute("PRAGMA journal_mode=WAL")
                        break
                    except sqlite3.OperationalError as exc:
                        if _is_sqlite_busy_error(exc) and attempt < 24:
                            _sqlite_busy_sleep(attempt)
                            continue
                        raise
            return con
        except Exception:
            try:
                con.close()
            except Exception:
                pass
            raise

    def _prune_dead_ro_conns(self) -> None:
        live_tids = {t.ident for t in threading.enumerate() if t.ident is not None}
        to_close: list[tuple[sqlite3.Connection, threading.RLock]] = []
        with self._conn_lock:
            if len(self._ro_conns) <= 16:
                return
            dead_tids = [tid for tid in self._ro_conns if tid not in live_tids]
            for tid in dead_tids:
                pair = self._ro_conns.pop(tid, None)
                if pair is not None:
                    to_close.append(pair)
        for con, rlk in to_close:
            with rlk:
                try:
                    con.close()
                except Exception:
                    pass

    def _get_reader(self) -> tuple[sqlite3.Connection, threading.RLock]:
        tid = threading.get_ident()
        pair = getattr(self._tls, "ro_pair", None)
        if pair is not None:
            with self._conn_lock:
                if not self._closed and self._ro_conns.get(tid) is pair:
                    return pair
        if self._closed:
            raise RuntimeError("BufferedAceStatePool is closed")
        con = self._make_conn(readonly=True)
        rlk = threading.RLock()
        pair = (con, rlk)
        old_pair: tuple[sqlite3.Connection, threading.RLock] | None = None
        need_prune = False
        with self._conn_lock:
            if self._closed:
                try:
                    con.close()
                except Exception:
                    pass
                raise RuntimeError("BufferedAceStatePool is closed")
            old_pair = self._ro_conns.get(tid)
            self._ro_conns[tid] = pair
            need_prune = len(self._ro_conns) > 16
        if old_pair is not None and old_pair is not pair:
            old_con, old_lk = old_pair
            with old_lk:
                try:
                    old_con.close()
                except Exception:
                    pass
        self._tls.ro_pair = pair
        self._tls.con = con
        self._tls.data_ver = -1
        self._tls.snap_mutations = {}
        self._tls.snap_mem_by_root = {}
        self._tls.snap_repo_anchors_by_repo = {}
        if need_prune:
            self._prune_dead_ro_conns()
        return pair

    def _refresh_reader_if_needed(self) -> None:
        if self._closed:
            return
        try:
            rcon, rlk = self._get_reader()
        except RuntimeError:
            return
        with rlk:
            if self._closed:
                return
            try:
                dver = int(rcon.execute("PRAGMA data_version").fetchone()[0])
            except sqlite3.ProgrammingError:
                return
            if dver != self._tls.data_ver:
                try:
                    muts = {str(r[0]): int(r[1]) for r in rcon.execute("SELECT norm_path, mutated_at_ns FROM file_mutations")}
                except sqlite3.OperationalError:
                    muts = {}
                by_root: dict[str, list[tuple[str, str, str]]] = collections.defaultdict(list)
                try:
                    mems = rcon.execute("SELECT root_cid, key, kind, files_json FROM memory_entries").fetchall()
                    for rcid, k, kind, fj in mems:
                        by_root[str(rcid)].append((str(k), str(kind), str(fj or "[]")))
                except sqlite3.OperationalError:
                    pass
                anchors_by_repo: dict[str, dict[str, list[dict[str, Any]]]] = {}
                try:
                    rka_cols = {
                        r[1] for r in rcon.execute("PRAGMA table_info(repo_knowledge_anchors)").fetchall()
                    }
                    sha256_expr = "COALESCE(rka.body_sha256, '')" if "body_sha256" in rka_cols else "''"
                    anc_rows = rcon.execute(
                        "SELECT rk.repo_id, rk.id, rk.key, rk.kind, rk.value, rk.verified_at, "
                        f"       rka.rel_path, rka.norm_path, rka.symbol_name, rka.body_sha1, {sha256_expr}, "
                        "       rka.file_mtime_ns, rka.file_size "
                        "FROM repo_knowledge_anchors rka "
                        "JOIN repo_knowledge rk ON rk.id = rka.entry_id "
                        "ORDER BY rk.verified_at DESC"
                    ).fetchall()
                    for row in anc_rows:
                        rid = str(row[0])
                        np_key = str(row[7])
                        repo_map = anchors_by_repo.setdefault(rid, {})
                        repo_map.setdefault(np_key, []).append(
                            {
                                "entry_id": int(row[1]),
                                "repo_id": rid,
                                "key": str(row[2]),
                                "kind": str(row[3]),
                                "value": str(row[4]),
                                "verified_at": float(row[5]),
                                "rel_path": str(row[6]),
                                "norm_path": np_key,
                                "symbol_name": str(row[8] or ""),
                                "body_sha1": str(row[9] or ""),
                                "body_sha256": str(row[10] or ""),
                                "file_mtime_ns": int(row[11] or 0),
                                "file_size": int(row[12] if row[12] is not None else -1),
                            }
                        )
                except sqlite3.OperationalError:
                    pass
                self._tls.snap_mutations = muts
                self._tls.snap_mem_by_root = dict(by_root)
                self._tls.snap_repo_anchors_by_repo = anchors_by_repo
                self._tls.data_ver = dver
                self._refresh_count += 1

    def get_mutations_snapshot(self) -> dict[str, int]:
        """Return per-thread-local cached file_mutations map (auto-refreshed on PRAGMA data_version change)."""
        if self._closed:
            return {}
        self._refresh_reader_if_needed()
        return dict(getattr(self._tls, "snap_mutations", {}))

    def get_repo_invariants_snapshot(
        self,
        repo_id: str,
        *,
        kinds: tuple[str, ...] | frozenset[str] | None = ("invariant", "hotspot", "contract"),
    ) -> dict[str, list[dict[str, Any]]]:
        """Return PRAGMA data_version-guarded repo_knowledge_anchors snapshot keyed by `norm_path`."""
        if self._closed or not repo_id:
            return {}
        self._refresh_reader_if_needed()
        repo_map = getattr(self._tls, "snap_repo_anchors_by_repo", {}).get(str(repo_id))
        if not repo_map:
            return {}
        if kinds is None:
            return {np: [dict(item) for item in items] for np, items in repo_map.items()}
        kind_set = set(kinds)
        out: dict[str, list[dict[str, Any]]] = {}
        for np, items in repo_map.items():
            filtered = [dict(item) for item in items if item.get("kind") in kind_set]
            if filtered:
                out[np] = filtered
        return out

    def enqueue_seen(
        self,
        root_cid: str,
        abs_path: str,
        *,
        mode: str = "outline",
        range_str: str = "",
        agent_cid: str = "",
        mtime_ns: int | None = None,
        size_bytes: int | None = None,
    ) -> None:
        """Queue a `seen_files` observation in memory for lock-free batched WAL flushing."""
        if self._closed:
            return
        if mtime_ns is None or size_bytes is None:
            st = os.stat(abs_path)
            mtime_ns = st.st_mtime_ns
            size_bytes = st.st_size
        np = norm_path_key(abs_path)
        row = (
            str(root_cid or "default"),
            np,
            int(mtime_ns),
            int(size_bytes),
            str(agent_cid or ""),
            str(mode or "outline"),
            str(range_str if range_str else mode),
            time.time(),
        )
        with self._buf_lock:
            self._seen_buf.append(row)

    def record_seen_and_check_mem(
        self,
        abs_path: str,
        root_cid: str = "default",
        *,
        mode: str = "outline",
        range_str: str = "",
        agent_cid: str = "",
    ) -> list[tuple[str, str, str]]:
        """Queue a `seen_files` row and return matching `(key, kind, files_json)` memory entries lock-free."""
        if self._closed:
            return []
        self.enqueue_seen(
            root_cid=root_cid,
            abs_path=abs_path,
            mode=mode,
            range_str=range_str,
            agent_cid=agent_cid,
        )
        self._refresh_reader_if_needed()
        base = os.path.basename(abs_path)
        return [x for x in getattr(self._tls, "snap_mem_by_root", {}).get(str(root_cid or "default"), ()) if base in x[2]]

    def flush(self) -> int:
        """Flush buffered `seen_files` rows in a single atomic BEGIN IMMEDIATE transaction.

        Preserves queued batch in `self._seen_buf` until COMMIT succeeds; retries transient
        SQLITE_BUSY with jittered backoff and rolls back explicitly on error.
        """
        _key, path_lk = get_sqlite_path_lock(self.db_path)
        with self._writer_lock:
            if self._closed:
                return 0
            with self._buf_lock:
                if not self._seen_buf:
                    return 0
                batch_len = len(self._seen_buf)
                batch = list(self._seen_buf)

            with path_lk:
                for attempt in range(16):
                    in_tx = False
                    try:
                        self._writer_con.execute("BEGIN IMMEDIATE")
                        in_tx = True
                        self._writer_con.executemany(
                            "INSERT INTO seen_files(root_cid, norm_path, mtime_ns, size_bytes, agent_cid, mode, range_str, ts) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            batch,
                        )
                        self._writer_con.execute("COMMIT")
                        in_tx = False
                        break
                    except sqlite3.OperationalError as exc:
                        if in_tx or self._writer_con.in_transaction:
                            try:
                                self._writer_con.execute("ROLLBACK")
                            except Exception:
                                pass
                        if _is_sqlite_busy_error(exc) and attempt < 15:
                            _sqlite_busy_sleep(attempt)
                            continue
                        raise
                    except Exception:
                        if in_tx or self._writer_con.in_transaction:
                            try:
                                self._writer_con.execute("ROLLBACK")
                            except Exception:
                                pass
                        raise

            # Pop ONLY the committed prefix after COMMIT succeeds (concurrently appended rows stay intact!)
            with self._buf_lock:
                for _ in range(batch_len):
                    if self._seen_buf:
                        self._seen_buf.popleft()
            self._flush_count += 1
            self._flushed_rows += batch_len
            return batch_len

    def _flush_loop(self) -> None:
        while not self._stop_ev.wait(self.flush_interval_sec):
            try:
                self.flush()
            except Exception:
                pass

    def stats(self) -> dict[str, int]:
        with self._buf_lock:
            pending = len(self._seen_buf)
        with self._conn_lock:
            ro_count = len(self._ro_conns)
        return {
            "pending_rows": pending,
            "flush_count": self._flush_count,
            "flushed_rows": self._flushed_rows,
            "reader_refreshes": self._refresh_count,
            "ro_conns": ro_count,
        }

    def close(self) -> None:
        if self._closed:
            return
        self._stop_ev.set()
        if self._flusher.is_alive() and threading.current_thread() is not self._flusher:
            self._flusher.join(timeout=2.0)
        try:
            self.flush()
        except Exception:
            pass
        finally:
            with self._writer_lock:
                self._closed = True
                try:
                    self._writer_con.close()
                except Exception:
                    pass
            with self._conn_lock:
                self._closed = True
                ro_pairs = list(self._ro_conns.values())
                self._ro_conns.clear()
            for c, rlk in ro_pairs:
                with rlk:
                    try:
                        c.close()
                    except Exception:
                        pass
            if hasattr(self._tls, "ro_pair"):
                self._tls.ro_pair = None
            if hasattr(self._tls, "con"):
                self._tls.con = None


def get_state_pool(
    db_path: str | Path | None = None,
    flush_interval_sec: float = 0.25,
) -> BufferedAceStatePool:
    """Return process-singleton BufferedAceStatePool for `db_path` (defaults to current ACE_STATE_DB)."""
    target = Path(db_path) if db_path is not None else ACE_STATE_DB
    key = norm_path_key(str(target))
    with _STATE_POOLS_LOCK:
        pool = _STATE_POOLS.get(key)
        if pool is None or pool._closed:
            pool = BufferedAceStatePool(db_path=target, flush_interval_sec=flush_interval_sec)
            _STATE_POOLS[key] = pool
        return pool


def close_all_state_pools() -> int:
    """Flush and close every process-singleton BufferedAceStatePool (releases all SQLite handles)."""
    with _STATE_POOLS_LOCK:
        pools = list(_STATE_POOLS.values())
        _STATE_POOLS.clear()
    closed = 0
    for pool in pools:
        try:
            pool.close()
            closed += 1
        except Exception:
            pass
    return closed


# -------------------- Comment-Aware Grep Match Classifier --------------------

_PREPROC_DIRECTIVE_RE = re.compile(
    r"^#\s*(?:include|define|if|ifdef|ifndef|elif|else|endif|version|extension|pragma|moj_import|undef|line|error|warning)\b"
)
_LUA_SQL_EXTS = frozenset({".lua", ".sql"})
_PY_EXTS = frozenset({".py", ".pyw", ".pyi"})
_MD_EXTS = frozenset({".md", ".markdown"})
_CHAR_LITERAL_ONLY_EXTS = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx",
    ".java", ".cs", ".rs", ".go", ".kt", ".kts",
    ".glsl", ".vsh", ".fsh", ".vert", ".frag", ".comp", ".geom", ".tesc", ".tese", ".wgsl",
})
_C_BLOCK_COMMENT_EXTS = _CHAR_LITERAL_ONLY_EXTS | frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css",
})


def _scan_line_comment_ranges(
    line: str,
    ext: str = "",
    in_block_comment: bool = False,
) -> tuple[list[tuple[int, int]], bool]:
    """Return (list of [start, end) comment spans on `line`, end_in_block_comment)."""
    use_lua_sql = ext in _LUA_SQL_EXTS
    use_slash = (not use_lua_sql) and (ext not in _PY_EXTS)
    use_c_block = ext in _C_BLOCK_COMMENT_EXTS
    char_only_sq = ext in _CHAR_LITERAL_ONLY_EXTS

    ranges: list[tuple[int, int]] = []
    n = len(line)
    i = 0
    in_q = ""
    in_blk = bool(in_block_comment and use_c_block)
    blk_start = 0 if in_blk else -1

    while i < n:
        if in_blk:
            end_i = line.find("*/", i)
            if end_i == -1:
                ranges.append((blk_start, n))
                return ranges, True
            ranges.append((blk_start, end_i + 2))
            in_blk = False
            blk_start = -1
            i = end_i + 2
            continue

        ch = line[i]
        if in_q:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_q:
                in_q = ""
            i += 1
            continue

        if ch == '"':
            in_q = '"'
            i += 1
            continue
        if ch == "'":
            if char_only_sq:
                if i + 2 < n and line[i + 1] != "\\" and line[i + 2] == "'":
                    i += 3
                    continue
                if i + 3 < n and line[i + 1] == "\\" and line[i + 3] == "'":
                    i += 4
                    continue
                i += 1
                continue
            in_q = "'"
            i += 1
            continue

        if use_slash and ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                ranges.append((i, n))
                return ranges, False
            if use_c_block and nxt == "*":
                in_blk = True
                blk_start = i
                i += 2
                continue
        if use_lua_sql and ch == "-" and i + 1 < n and line[i + 1] == "-":
            ranges.append((i, n))
            return ranges, False
        i += 1

    if in_blk and blk_start >= 0:
        ranges.append((blk_start, n))
    return ranges, in_blk


def compute_block_comment_entry_flags(lines: list[str], rel_path: str = "") -> list[bool]:
    """Return per-line flag indicating whether line begins inside an open `/* ... */` block comment."""
    ext = os.path.splitext(rel_path)[1].lower() if rel_path else ""
    if ext not in _C_BLOCK_COMMENT_EXTS:
        return [False] * len(lines)
    flags: list[bool] = []
    in_blk = False
    for ln in lines:
        flags.append(in_blk)
        if in_blk or "/*" in ln:
            _, in_blk = _scan_line_comment_ranges(ln, ext, in_block_comment=in_blk)
    return flags


def is_comment_grep_match(
    line: str,
    match_start: int | None = None,
    rel_path: str = "",
    *,
    in_block_comment: bool = False,
    all_match_starts: list[int] | None = None,
) -> bool:
    """Return True if a grep match on `line` is comment-only (pure comment line or strictly inside comment)."""
    ext = os.path.splitext(rel_path)[1].lower() if rel_path else ""
    st = line.lstrip()
    if not st:
        return False
    if st.startswith(("//", "/*", "*/")):
        return True
    if ext not in _MD_EXTS:
        if st.startswith("*"):
            return True
        if st.startswith("#"):
            if ext in _PY_EXTS:
                return True
            if not st.startswith(("#[", "#![")) and not _PREPROC_DIRECTIVE_RE.match(st):
                return True
    if ext in _LUA_SQL_EXTS and st.startswith("--"):
        return True

    positions = (
        list(all_match_starts)
        if all_match_starts
        else ([match_start] if (match_start is not None and match_start >= 0) else [])
    )
    if not positions and not in_block_comment:
        return False
    ranges, _ = _scan_line_comment_ranges(line, ext, in_block_comment=in_block_comment)
    if not ranges:
        return False
    if not positions:
        return in_block_comment
    return all(any(lo <= pos < hi for lo, hi in ranges) for pos in positions)
