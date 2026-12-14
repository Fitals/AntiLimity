#!/usr/bin/env python3
"""AntiLimity v0.1.4.1 — UltraCode Adaptive Intelligence & Orchestration Engine (`ace_ultracode.py`).

Pure Python 3.10-3.14 stdlib engine implementing:
  - Dual-store atomic persistence (quota_guard_config.json["ultracode"] sibling-safe merge +
    durable ace_state.db + hot %TEMP%/agy_quota_guard/state.db WAL v12) with %TEMP%-wipe
    auto-rehydration and monotonic config_epoch propagation.
  - Pure 32-bit integer complexity classifier (T0/T1/T2/T3, EN+RU stems, prompt-gated topology
    dampener, T3 parallelizability gate, max_tier clamp, asymmetric -10pt / dwell>=2 hysteresis)
    with 100% parity against C++20 quota_guard_fast.cpp.
  - One-shot grounded context_pack (<= 8,400 B, 0 spills) fusing AceGraphEngine, AceFtsEngine,
    Repo World Model 2.0 invariants, Admin decisions/checkpoints, and durable Mission Anchor.
  - Durable Mission Anchor, 4-stage Workstream Planner (path safety, Kahn DAG wave sort,
    extensional + exact symbolic glob overlap rejection, warm graph CONTRACT_COUPLING warning),
    runtime SEC-12C file-ownership locks, replan_workstream, and merge_wave (ace_branch Gate 1.5
    + 3-way CoW + Admin pre-merge Tier A checkpoint).
  - Hypothesis & Critique ledger + zero-spawn A->B->A SHA-256 edit oscillation / repeat-error /
    reread thrash detector ([ULTRACODE PIVOT] <= 420 B).
  - Hook helpers (delta-gated PreInvocation <= 550 B / fused Admin+UC <= 720 B, unified root-only
    bounded Stop Blind-Spot Audit, SEC-12A..12C validator), MCP tool dispatch, PCSC v2.3
    UltraCode section (0 B OFF, <= 450 B ON), and full CLI for ultracode.bat.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import posixpath
import re
import sqlite3
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common

VALID_TIERS: tuple[str, ...] = ace_common.VALID_ULTRACODE_TIERS
_TIER_RANK: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3}
_RANK_TIER: tuple[str, ...] = ("T0", "T1", "T2", "T3")

ULTRACODE_SCHEMA_SQL: str = ace_common.ULTRACODE_SCHEMA_SQL
ULTRACODE_TABLES: frozenset[str] = ace_common.ULTRACODE_TABLES

_MAX_CONTEXT_PACK_BYTES = 8_400
_MAX_BRIEF_BYTES = 1_600
_MAX_PIVOT_BYTES = 420
_MAX_STRUCTURED_BYTES = 8_400
_MAX_HASH_FILE_BYTES = 2 * 1024 * 1024

_FORBIDDEN_LOCAL_PERM_KEYS: frozenset[str] = frozenset({
    "mode",
    "autonomy_mode",
    "autonomy",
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
_FORCE_ASK_UC_ACTIONS: frozenset[str] = frozenset({
    "set_enabled", "enable", "disable", "on", "off", "set_policy", "set_config",
})
_FENCED_BACKTICK_RE = re.compile(r"```[\s\S]*?(?:```|$)")
_FENCED_TILDE_RE = re.compile(r"~~~[\s\S]*?(?:~~~|$)")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")

# ---------------------------------------------------------------------------
# Frozen §4.1 Complexity Classifier Constants (100% C++20 <-> Python Parity)
# ---------------------------------------------------------------------------

_SRC_EXTS: tuple[str, ...] = (
    ".py", ".cpp", ".cc", ".h", ".hpp", ".c", ".java", ".kt", ".ts", ".tsx",
    ".js", ".mjs", ".rs", ".go", ".cs", ".glsl", ".vert", ".frag", ".fsh", ".vsh",
    ".sql", ".json", ".toml", ".yaml", ".yml", ".ps1", ".bat", ".html", ".css", ".cmake",
)

_I1_STEMS: tuple[str, ...] = (
    "refactor", "architect", "redesign", "migrate", "migration", "rewrite",
    "decouple", "modulariz", "schema change",
    "рефактор", "архитектур", "миграц", "перепис", "декомпоз",
)
_I2_STEMS: tuple[str, ...] = (
    "race condition", "deadlock", "concurrency", "thread-safe", "thread safe",
    "toctou", "invariant", "memory leak", "handle leak", "flaky", "root cause",
    "root-cause", "subtle", "regression", "edge case", "corner case", "corruption",
    "гонк", "дедлок", "многопоточ", "инвариант", "утечк", "регресс", "первопричин", "краевые случа",
)
_I3_STEMS: tuple[str, ...] = (
    "security", "audit", "adversarial", "vulnerabilit", "hardening", "bypass",
    "sandbox escape", "injection", "fuzz",
    "аудит", "безопасност", "уязвимост", "обход",
)
_I4_STEMS: tuple[str, ...] = (
    "parallel", "workstream", "swarm", "multi-agent", "multi-module",
    "cross-module", "cross-subsystem", "end-to-end", "stabiliz",
    "across the codebase", "all modules", "all subsystems",
    "параллельн", "мультимодуль", "мультиагент", "стабилизац", "по всему проекту", "все модул",
)
_I5_STEMS: tuple[str, ...] = (
    "implement", "fix", "debug", "add support", "optimize", "benchmark", "test suite",
    "исправ", "реализ", "добав", "оптимиз", "бенчмарк",
)
_TRIVIAL_STEMS: tuple[str, ...] = (
    "typo", "rename", "one-liner", "one line", "quick fix", "just change",
    "update version", "bump version", "fix comment", "docstring", "format", "lint fix",
    "опечатк", "переимен", "быстрый фикс", "просто поменяй", "комментар",
)
_QA_MUTATION_STEMS: tuple[str, ...] = (
    "fix", "edit", "write", "implement", "refactor", "add", "remove", "migrate", "create",
    "исправ", "измен", "добав", "удал", "реализ",
)
_QA_FIRST_WORDS: frozenset[str] = frozenset({
    "what", "why", "how", "where", "explain", "show", "list",
    "что", "как", "где", "почему", "объясни", "покажи",
})
_TOKEN_STRIP_CHARS = "`'\"()[]{},;:!?"

_DEEP_ROLE_HINTS: tuple[str, ...] = (
    "architect", "debug", "critic", "review", "audit", "security", "design",
    "root cause", "root-cause", "adversarial", "revers", "verify", "verifier",
    "архитек", "отлад", "критик", "аудит", "безопасн", "реверс",
)

_STOP_BLOCKER_PHRASES: tuple[str, ...] = (
    "[admin_blocked:",
    "[ultracode_blocked:",
    "external push consent",
    "git push requires",
    "confirm git push",
    "missing credentials",
    "missing api key",
    "no api key",
    "authentication required",
    "credentials required",
    "forbid_os_elevation",
    "never_elevate_permissions",
    "sec-11a",
    "sec-11b",
    "sec-11c",
    "sec-12a",
    "sec-12b",
    "uac elevation",
    "administrator privileges required",
    "out-of-workspace",
    "outside authorized_roots",
    "outside locked authorized_roots",
    "quota exhausted",
    "network unreachable",
    "подтверждение git push",
    "необходимы учётные данные",
    "отсутствует api",
    "права администратора",
    "вне authorized_roots",
)


# ---------------------------------------------------------------------------
# Internal Byte-Clamping, Path & SQLite Dual-Store Helpers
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


def _extract_ultracode(
    cfg: dict[str, Any] | None = None,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    if cfg is None:
        return ace_common.load_ultracode_config(config_path)
    if isinstance(cfg, dict):
        if isinstance(cfg.get("ultracode"), dict):
            return ace_common.normalize_ultracode_config(cfg["ultracode"])
        if any(
            k in cfg
            for k in (
                "enabled",
                "max_tier",
                "pinned_tier",
                "auto_complexity_routing",
                "never_elevate_permissions",
                "workstream_lock_enforcement",
            )
        ):
            return ace_common.normalize_ultracode_config(cfg)
    return ace_common.default_ultracode_config()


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


_UC_SCHEMA_LOCK = threading.Lock()
_UC_SCHEMA_READY: set[tuple[str, bool]] = set()


def _open_uc_db(db_path: Path, *, ensure_ace_full: bool = False) -> sqlite3.Connection:
    key = ace_common.norm_path_key(db_path)
    needs_init = True
    try:
        exists_nonempty = db_path.is_file() and db_path.stat().st_size > 0
    except OSError:
        exists_nonempty = False
    with _UC_SCHEMA_LOCK:
        if not exists_nonempty:
            _UC_SCHEMA_READY.discard((key, False))
            _UC_SCHEMA_READY.discard((key, True))
        elif (key, ensure_ace_full) in _UC_SCHEMA_READY or (not ensure_ace_full and (key, True) in _UC_SCHEMA_READY):
            needs_init = False

    con = ace_common.open_sqlite_wal(db_path, init_wal=needs_init, timeout=10.0)
    try:
        if needs_init:
            if ensure_ace_full:
                ace_common.ensure_ace_state_schema(con)
            else:
                ace_common.ensure_ultracode_tables(con)
            with _UC_SCHEMA_LOCK:
                _UC_SCHEMA_READY.add((key, ensure_ace_full))
        return con
    except Exception:
        con.close()
        raise


def _row_to_dict(cur: sqlite3.Cursor, row: tuple[Any, ...] | None) -> dict[str, Any] | None:
    if row is None or cur.description is None:
        return None
    return {col[0]: row[idx] for idx, col in enumerate(cur.description)}


def _json_loads_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return list(raw)
    if not raw:
        return []
    try:
        val = json.loads(str(raw))
        return val if isinstance(val, list) else []
    except Exception:
        return []


def _json_loads_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if not raw:
        return {}
    try:
        val = json.loads(str(raw))
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


def _write_ultracode_state_to_db(
    db_path: Path,
    uc_cfg: dict[str, Any],
    updated_by: str,
    *,
    ensure_ace_full: bool = False,
) -> None:
    now = int(uc_cfg.get("updated_at") or time.time())
    con = _open_uc_db(db_path, ensure_ace_full=ensure_ace_full)
    try:
        def _tx() -> None:
            con.execute(
                """
                INSERT INTO ultracode_state(
                    id, enabled, auto_complexity_routing, max_tier, pinned_tier,
                    context_pack_max_bytes, pre_inv_max_bytes, combined_pre_inv_max_bytes,
                    anti_thrash_enabled, oscillation_window, reread_thrash_threshold,
                    blind_spot_audit_enabled, max_blind_spot_audits_per_turn,
                    workstream_lock_enforcement, smart_subagent_routing,
                    never_elevate_permissions, config_epoch, updated_at, updated_by
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    enabled=excluded.enabled,
                    auto_complexity_routing=excluded.auto_complexity_routing,
                    max_tier=excluded.max_tier,
                    pinned_tier=excluded.pinned_tier,
                    context_pack_max_bytes=excluded.context_pack_max_bytes,
                    pre_inv_max_bytes=excluded.pre_inv_max_bytes,
                    combined_pre_inv_max_bytes=excluded.combined_pre_inv_max_bytes,
                    anti_thrash_enabled=excluded.anti_thrash_enabled,
                    oscillation_window=excluded.oscillation_window,
                    reread_thrash_threshold=excluded.reread_thrash_threshold,
                    blind_spot_audit_enabled=excluded.blind_spot_audit_enabled,
                    max_blind_spot_audits_per_turn=excluded.max_blind_spot_audits_per_turn,
                    workstream_lock_enforcement=excluded.workstream_lock_enforcement,
                    smart_subagent_routing=excluded.smart_subagent_routing,
                    never_elevate_permissions=1,
                    config_epoch=excluded.config_epoch,
                    updated_at=excluded.updated_at,
                    updated_by=excluded.updated_by
                """,
                (
                    1 if uc_cfg["enabled"] else 0,
                    1 if uc_cfg["auto_complexity_routing"] else 0,
                    str(uc_cfg["max_tier"]),
                    str(uc_cfg["pinned_tier"]),
                    int(uc_cfg["context_pack_max_bytes"]),
                    int(uc_cfg["pre_inv_max_bytes"]),
                    int(uc_cfg["combined_pre_inv_max_bytes"]),
                    1 if uc_cfg["anti_thrash_enabled"] else 0,
                    int(uc_cfg["oscillation_window"]),
                    int(uc_cfg["reread_thrash_threshold"]),
                    1 if uc_cfg["blind_spot_audit_enabled"] else 0,
                    int(uc_cfg["max_blind_spot_audits_per_turn"]),
                    1 if uc_cfg["workstream_lock_enforcement"] else 0,
                    1 if uc_cfg["smart_subagent_routing"] else 0,
                    int(uc_cfg["config_epoch"]),
                    now,
                    str(updated_by or uc_cfg.get("updated_by") or "default")[:64],
                ),
            )

        ace_common.sqlite_write_immediate(con, db_path, _tx)
    finally:
        con.close()


def _persist_ultracode_dual_store(
    uc_cfg: dict[str, Any],
    updated_by: str,
    *,
    config_path: str | Path | None = None,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> dict[str, Any]:
    """Persist UltraCode config atomically: JSON config (sibling-safe) -> ace_state.db -> hot state.db."""
    normed = ace_common.normalize_ultracode_config(uc_cfg)
    normed["never_elevate_permissions"] = True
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
    # Strictly mutate ONLY sibling key "ultracode" — NEVER touch "autonomy" or any other key!
    full_cfg["ultracode"] = normed
    _atomic_write_json(cfg_p, full_cfg)
    ace_common.invalidate_ultracode_config_cache(cfg_p)

    ace_db_p = _resolve_ace_db_path(ace_db)
    _write_ultracode_state_to_db(ace_db_p, normed, updated_by, ensure_ace_full=True)

    state_db_p = _resolve_state_db_path(state_db)
    try:
        _write_ultracode_state_to_db(state_db_p, normed, updated_by, ensure_ace_full=False)
    except Exception:
        pass
    return normed


def _default_uc_session_row(
    cid: str,
    *,
    root_cid: str = "",
    repo_root: str = "",
    config_epoch: int = 1,
    pinned_tier: str = "",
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
        "config_epoch": int(config_epoch),
        "tier": pinned_tier if pinned_tier in VALID_TIERS else "T0",
        "tier_score": 0,
        "pinned_tier": pinned_tier if pinned_tier in VALID_TIERS else "",
        "dwell_turns": 0,
        "mission_id": "",
        "last_user_input_hash": "",
        "last_injected_hash": "",
        "last_injected_anchor_hash": "",
        "last_anchor_inject_turn": 0,
        "seen_checkpoint_step": 0,
        "turn_counter": 0,
        "consecutive_errors": 0,
        "last_error_sig": "",
        "oscillation_count": 0,
        "reread_thrash_count": 0,
        "pivot_required": 0,
        "pivot_reason": "",
        "edit_history_json": "[]",
        "edited_files_json": "[]",
        "edited_files_count": 0,
        "distinct_modules_count": 0,
        "last_edit_at": 0,
        "last_verify_pass_at": 0,
        "blind_spot_audit_count": 0,
        "last_audit_turn_step": -1,
        "repo_file_count": 0,
        "cached_max_impact": 0,
        "created_at": now,
        "updated_at": now,
    }


def _read_uc_session_from_db(db_path: Path, cid: str) -> dict[str, Any] | None:
    if not cid or not db_path.is_file():
        return None
    con = _open_uc_db(db_path, ensure_ace_full=False)
    try:
        cur = con.execute("SELECT * FROM ultracode_sessions WHERE cid = ?", (cid,))
        return _row_to_dict(cur, cur.fetchone())
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()


def _upsert_uc_session_to_db(
    db_path: Path,
    sess: dict[str, Any],
    *,
    ensure_ace_full: bool = False,
) -> None:
    con = _open_uc_db(db_path, ensure_ace_full=ensure_ace_full)
    try:
        def _tx() -> None:
            con.execute(
                """
                INSERT INTO ultracode_sessions(
                    cid, root_cid, repo_id, repo_root, config_epoch, tier, tier_score,
                    pinned_tier, dwell_turns, mission_id, last_user_input_hash,
                    last_injected_hash, last_injected_anchor_hash, last_anchor_inject_turn,
                    seen_checkpoint_step, turn_counter, consecutive_errors, last_error_sig,
                    oscillation_count, reread_thrash_count, pivot_required, pivot_reason,
                    edit_history_json, edited_files_json, edited_files_count,
                    distinct_modules_count, last_edit_at, last_verify_pass_at,
                    blind_spot_audit_count, last_audit_turn_step, repo_file_count,
                    cached_max_impact, created_at, updated_at
                ) VALUES (
                    :cid, :root_cid, :repo_id, :repo_root, :config_epoch, :tier, :tier_score,
                    :pinned_tier, :dwell_turns, :mission_id, :last_user_input_hash,
                    :last_injected_hash, :last_injected_anchor_hash, :last_anchor_inject_turn,
                    :seen_checkpoint_step, :turn_counter, :consecutive_errors, :last_error_sig,
                    :oscillation_count, :reread_thrash_count, :pivot_required, :pivot_reason,
                    :edit_history_json, :edited_files_json, :edited_files_count,
                    :distinct_modules_count, :last_edit_at, :last_verify_pass_at,
                    :blind_spot_audit_count, :last_audit_turn_step, :repo_file_count,
                    :cached_max_impact, :created_at, :updated_at
                )
                ON CONFLICT(cid) DO UPDATE SET
                    root_cid=excluded.root_cid,
                    repo_id=excluded.repo_id,
                    repo_root=excluded.repo_root,
                    config_epoch=excluded.config_epoch,
                    tier=excluded.tier,
                    tier_score=excluded.tier_score,
                    pinned_tier=excluded.pinned_tier,
                    dwell_turns=excluded.dwell_turns,
                    mission_id=excluded.mission_id,
                    last_user_input_hash=excluded.last_user_input_hash,
                    last_injected_hash=excluded.last_injected_hash,
                    last_injected_anchor_hash=excluded.last_injected_anchor_hash,
                    last_anchor_inject_turn=excluded.last_anchor_inject_turn,
                    seen_checkpoint_step=excluded.seen_checkpoint_step,
                    turn_counter=excluded.turn_counter,
                    consecutive_errors=excluded.consecutive_errors,
                    last_error_sig=excluded.last_error_sig,
                    oscillation_count=excluded.oscillation_count,
                    reread_thrash_count=excluded.reread_thrash_count,
                    pivot_required=excluded.pivot_required,
                    pivot_reason=excluded.pivot_reason,
                    edit_history_json=excluded.edit_history_json,
                    edited_files_json=excluded.edited_files_json,
                    edited_files_count=excluded.edited_files_count,
                    distinct_modules_count=excluded.distinct_modules_count,
                    last_edit_at=excluded.last_edit_at,
                    last_verify_pass_at=excluded.last_verify_pass_at,
                    blind_spot_audit_count=excluded.blind_spot_audit_count,
                    last_audit_turn_step=excluded.last_audit_turn_step,
                    repo_file_count=excluded.repo_file_count,
                    cached_max_impact=excluded.cached_max_impact,
                    updated_at=excluded.updated_at
                """,
                sess,
            )

        ace_common.sqlite_write_immediate(con, db_path, _tx)
    finally:
        con.close()


def _save_uc_session_dual(
    sess: dict[str, Any],
    *,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> None:
    sess["updated_at"] = int(time.time())
    ace_p = _resolve_ace_db_path(ace_db)
    _upsert_uc_session_to_db(ace_p, sess, ensure_ace_full=True)
    st_p = _resolve_state_db_path(state_db)
    try:
        _upsert_uc_session_to_db(st_p, sess, ensure_ace_full=False)
    except Exception:
        pass


def _rehydrate_records_to_hot_db(
    ace_p: Path,
    st_p: Path,
    cid: str,
    repo_id: str,
    uc_cfg: dict[str, Any] | None = None,
) -> int:
    """Copy durable missions, workstreams, hypotheses, and reviews from ace_state.db into hot state.db."""
    if not ace_p.is_file():
        return 0
    missions: list[tuple[Any, ...]] = []
    workstreams: list[tuple[Any, ...]] = []
    hypotheses: list[tuple[Any, ...]] = []
    reviews: list[tuple[Any, ...]] = []
    acon = _open_uc_db(ace_p, ensure_ace_full=False)
    try:
        missions = acon.execute(
            "SELECT mission_id, cid, root_cid, repo_id, repo_root, original_goal, "
            "acceptance_criteria_json, non_negotiables_json, completed_milestones_json, "
            "active_risks_json, revisions_json, status, anchor_sha256, created_at, updated_at "
            "FROM ultracode_missions WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
            "AND status = 'active' ORDER BY updated_at DESC LIMIT 10",
            (cid, repo_id),
        ).fetchall()
        workstreams = acon.execute(
            "SELECT workstream_id, mission_id, cid, root_cid, repo_id, repo_root, name, wave, "
            "depends_on_json, owner_cid, mode, write_globs_json, read_globs_json, branch_id, "
            "model_tier, status, goal, brief_text, blocker_reason, created_at, updated_at "
            "FROM ultracode_workstreams WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
            "AND status IN ('planned','running','blocked') ORDER BY wave ASC, updated_at DESC LIMIT 32",
            (cid, repo_id),
        ).fetchall()
        hypotheses = acon.execute(
            "SELECT hyp_id, mission_id, cid, repo_id, statement, prediction, status, "
            "evidence_json, attempt_count, created_at, updated_at "
            "FROM ultracode_hypotheses WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
            "AND status IN ('active','refuted','supported') ORDER BY updated_at DESC LIMIT 20",
            (cid, repo_id),
        ).fetchall()
        reviews = acon.execute(
            "SELECT review_id, mission_id, cid, repo_id, edited_files_json, checks_json, "
            "blind_spots_json, verdict, created_at "
            "FROM ultracode_reviews WHERE cid = ? OR (repo_id != '' AND repo_id = ?) "
            "ORDER BY created_at DESC LIMIT 8",
            (cid, repo_id),
        ).fetchall()
    except sqlite3.OperationalError:
        return 0
    finally:
        acon.close()

    total = len(missions) + len(workstreams) + len(hypotheses) + len(reviews)
    if total == 0 and uc_cfg is None:
        return 0

    try:
        if uc_cfg is not None:
            _write_ultracode_state_to_db(st_p, uc_cfg, uc_cfg.get("updated_by") or "rehydrate", ensure_ace_full=False)
        if total > 0:
            scon = _open_uc_db(st_p, ensure_ace_full=False)
            try:
                def _tx() -> None:
                    if missions:
                        scon.executemany(
                            "INSERT OR REPLACE INTO ultracode_missions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            missions,
                        )
                    if workstreams:
                        scon.executemany(
                            "INSERT OR REPLACE INTO ultracode_workstreams VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            workstreams,
                        )
                    if hypotheses:
                        scon.executemany(
                            "INSERT OR REPLACE INTO ultracode_hypotheses VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            hypotheses,
                        )
                    if reviews:
                        scon.executemany(
                            "INSERT OR REPLACE INTO ultracode_reviews VALUES (?,?,?,?,?,?,?,?,?)",
                            reviews,
                        )

                ace_common.sqlite_write_immediate(scon, st_p, _tx)
            finally:
                scon.close()
    except Exception:
        pass
    return total


def _hydrate_or_load_ultracode_session(
    cid: str,
    *,
    uc_cfg: dict[str, Any] | None = None,
    repo_root: str = "",
    root_cid: str = "",
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
    create_if_missing: bool = False,
) -> tuple[dict[str, Any] | None, bool]:
    """Load hot UltraCode session or auto-rehydrate from durable ace_state.db after %TEMP% wipe."""
    eff_cid = str(cid or "").strip()
    if not eff_cid:
        return None, False
    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)

    sess = _read_uc_session_from_db(st_p, eff_cid)
    if sess is not None:
        return sess, False

    # Hot miss -> check durable ace_state.db and rehydrate full session + mission/ws/hyp/rev
    dur_sess = _read_uc_session_from_db(ace_p, eff_cid)
    rid = ""
    if dur_sess and dur_sess.get("repo_id"):
        rid = str(dur_sess["repo_id"])
    elif repo_root and os.path.isdir(repo_root):
        rid, _ = ace_common.ace_repo_id(repo_root)

    if dur_sess is not None:
        try:
            _upsert_uc_session_to_db(st_p, dur_sess, ensure_ace_full=False)
            _rehydrate_records_to_hot_db(ace_p, st_p, eff_cid, rid, uc_cfg=uc_cfg)
        except Exception:
            pass
        return dur_sess, True

    # Even if session row wasn't created yet, rehydrate any active mission/workstream/hypothesis rows
    rehydrated_cnt = _rehydrate_records_to_hot_db(ace_p, st_p, eff_cid, rid, uc_cfg=uc_cfg)
    if not create_if_missing and rehydrated_cnt == 0:
        return None, False

    cfg_eff = uc_cfg if uc_cfg is not None else ace_common.default_ultracode_config()
    fresh = _default_uc_session_row(
        eff_cid,
        root_cid=root_cid or eff_cid,
        repo_root=repo_root,
        config_epoch=int(cfg_eff.get("config_epoch") or 1),
        pinned_tier=str(cfg_eff.get("pinned_tier") or ""),
    )
    if rehydrated_cnt > 0 and ace_p.is_file():
        # Link latest active mission if one exists in durable store
        acon = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            mrow = acon.execute(
                "SELECT mission_id, repo_id, repo_root FROM ultracode_missions "
                "WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) AND status = 'active' "
                "ORDER BY updated_at DESC LIMIT 1",
                (eff_cid, rid),
            ).fetchone()
            if mrow:
                fresh["mission_id"] = str(mrow[0])
                if not fresh["repo_id"] and mrow[1]:
                    fresh["repo_id"] = str(mrow[1])
                if not fresh["repo_root"] and mrow[2]:
                    fresh["repo_root"] = str(mrow[2])
        except sqlite3.OperationalError:
            pass
        finally:
            acon.close()
    if create_if_missing or rehydrated_cnt > 0:
        _save_uc_session_dual(fresh, state_db=st_p, ace_db=ace_p)
    return fresh, (rehydrated_cnt > 0)


# ---------------------------------------------------------------------------
# Deterministic POSIX Case-Insensitive Glob & Exact Symbolic Intersection
# ---------------------------------------------------------------------------

def _strip_win_ext_prefix(path_str: str) -> str:
    """Strip Win32 extended/device prefixes (\\\\?\\, \\\\.\\, //?/, //./, \\\\?\\UNC\\ -> \\\\) for canonical containment."""
    s = str(path_str or "").strip()
    for _ in range(8):
        if not s:
            return ""
        low = s.replace("\\", "/").lower()
        if low.startswith(("//?/unc/", "//./unc/")):
            s = "\\\\" + s[8:].lstrip("\\/")
            break
        if low.startswith(("//?/", "//./")):
            s = s[4:]
            continue
        break
    return s


def _norm_rel_posix(path_str: str, repo_root: str = "") -> str:
    s = _strip_win_ext_prefix(path_str)
    if not s:
        return ""
    rr = _strip_win_ext_prefix(repo_root) if repo_root else ""
    if rr and os.path.isabs(s):
        try:
            abs_p = os.path.abspath(s)
            abs_r = os.path.abspath(rr)
            rel = os.path.relpath(abs_p, abs_r)
            if rel == ".":
                return ""
            if not rel.startswith(".."):
                s = rel
            else:
                s = abs_p
        except ValueError:
            pass
    elif os.path.isabs(s):
        s = os.path.abspath(s)
    s = s.replace("\\", "/")
    # Preserve drive prefix (e.g. C:/...) while collapsing internal '.' and '..' segments
    drive_pref = ""
    if len(s) >= 2 and s[1] == ":" and s[0].isascii() and s[0].isalpha():
        drive_pref = s[:2]
        s = s[2:]
    s = posixpath.normpath(s)
    if s == ".":
        return ""
    while s.startswith("./"):
        s = s[2:]
    s = re.sub(r"/+", "/", s)
    res = (drive_pref + ("/" + s.lstrip("/") if s and not s.startswith("/") else s)) if drive_pref else s
    return res.rstrip("/")


def _is_path_under_root(abs_target: str, root_dir: str) -> tuple[bool, str]:
    """Return (contained, rel_posix) testing canonical containment of abs_target inside root_dir."""
    t_clean = _strip_win_ext_prefix(abs_target)
    r_clean = _strip_win_ext_prefix(root_dir)
    if not t_clean or not r_clean:
        return False, ""
    try:
        t_abs = os.path.abspath(t_clean)
        r_abs = os.path.abspath(r_clean)
    except OSError:
        return False, ""
    t_key = ace_common.norm_path_key(t_abs)
    r_key = ace_common.norm_path_key(r_abs)
    if t_key == r_key:
        return True, ""
    if t_key.startswith(r_key + os.sep) or t_key.startswith(r_key + "/"):
        try:
            rel = os.path.relpath(t_abs, r_abs)
            if not rel.startswith(".."):
                return True, _norm_rel_posix(rel)
        except ValueError:
            pass
    # Realpath fallback for mapped/cased paths
    try:
        t_real = os.path.realpath(t_abs)
        r_real = os.path.realpath(r_abs)
        tk_r = ace_common.norm_path_key(t_real)
        rk_r = ace_common.norm_path_key(r_real)
        if tk_r == rk_r:
            return True, ""
        if tk_r.startswith(rk_r + os.sep) or tk_r.startswith(rk_r + "/"):
            rel = os.path.relpath(t_real, r_real)
            if not rel.startswith(".."):
                return True, _norm_rel_posix(rel)
    except (OSError, ValueError):
        pass
    return False, ""


def _glob_match_segment_ci(pat: str, text: str) -> bool:
    """Iterative wildcard match for a single POSIX path segment supporting '*' and '?'."""
    p_len = len(pat)
    t_len = len(text)
    pi = 0
    ti = 0
    star_idx = -1
    match_ti = 0
    while ti < t_len:
        if pi < p_len and (pat[pi] == "?" or pat[pi] == text[ti]):
            pi += 1
            ti += 1
        elif pi < p_len and pat[pi] == "*":
            star_idx = pi
            match_ti = ti
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_ti += 1
            ti = match_ti
        else:
            return False
    while pi < p_len and pat[pi] == "*":
        pi += 1
    return pi == p_len


def _glob_match_ci(pattern: str, rel_path: str) -> bool:
    """Deterministic POSIX case-insensitive glob matcher supporting '*', '?', and '**' (0+ segments)."""
    p_norm = _norm_rel_posix(pattern).lower()
    t_norm = _norm_rel_posix(rel_path).lower()
    if not p_norm or not t_norm:
        return False
    p_segs = [s for s in p_norm.split("/") if s]
    t_segs = [s for s in t_norm.split("/") if s]
    np = len(p_segs)
    nt = len(t_segs)

    @functools.lru_cache(maxsize=None)
    def _dp(i: int, j: int) -> bool:
        if i == np and j == nt:
            return True
        if i == np:
            return False
        if p_segs[i] == "**":
            if _dp(i + 1, j):
                return True
            if j < nt and _dp(i, j + 1):
                return True
            return False
        if j == nt:
            return False
        if _glob_match_segment_ci(p_segs[i], t_segs[j]):
            return _dp(i + 1, j + 1)
        return False

    return _dp(0, 0)


def _segment_globs_overlap(sa: str, sb: str) -> bool:
    """Exact regular-language intersection check for two single-segment globs ('*', '?')."""
    na = len(sa)
    nb = len(sb)

    @functools.lru_cache(maxsize=None)
    def _dp(p: int, q: int) -> bool:
        if p == na and q == nb:
            return True
        if p < na and sa[p] == "*":
            if _dp(p + 1, q):
                return True
            if q < nb and _dp(p, q + 1):
                return True
            return False
        if q < nb and sb[q] == "*":
            if _dp(p, q + 1):
                return True
            if p < na and _dp(p + 1, q):
                return True
            return False
        if p < na and q < nb:
            if sa[p] == "?" or sb[q] == "?" or sa[p] == sb[q]:
                return _dp(p + 1, q + 1)
        return False

    return _dp(0, 0)


def _globs_may_overlap(pat_a: str, pat_b: str) -> bool:
    """Exact intensional symbolic intersection check for two POSIX globs ('*', '?', '**')."""
    a_norm = _norm_rel_posix(pat_a).lower()
    b_norm = _norm_rel_posix(pat_b).lower()
    if not a_norm or not b_norm:
        return False
    a_segs = [s for s in a_norm.split("/") if s]
    b_segs = [s for s in b_norm.split("/") if s]
    na = len(a_segs)
    nb = len(b_segs)

    @functools.lru_cache(maxsize=None)
    def _dp(i: int, j: int) -> bool:
        if i == na and j == nb:
            return True
        if i < na and a_segs[i] == "**":
            if _dp(i + 1, j):
                return True
            if j < nb and _dp(i, j + 1):
                return True
            return False
        if j < nb and b_segs[j] == "**":
            if _dp(i, j + 1):
                return True
            if i < na and _dp(i + 1, j):
                return True
            return False
        if i < na and j < nb:
            if _segment_globs_overlap(a_segs[i], b_segs[j]):
                return _dp(i + 1, j + 1)
        return False

    return _dp(0, 0)


def _validate_workstream_glob(raw_glob: str) -> tuple[bool, str, str]:
    """Fail-closed relative path/glob validator rejecting '..', abs/drive/UNC/ADS/tilde/reserved names."""
    if not isinstance(raw_glob, str) or not raw_glob.strip():
        return False, "", "empty_glob"
    s = raw_glob.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return False, "", "control_char"
    if s.startswith(("/", "\\")):
        return False, "", "absolute_path_forbidden"
    # Replace wildcard chars with safe placeholder 'a' before invoking ace_common path validator
    probe = s.replace("*", "a").replace("?", "a")
    ok, reason = ace_common.validate_safe_rel_or_abs_path(probe, allow_abs=False, reject_tilde=True)
    if not ok:
        return False, "", reason
    norm = _norm_rel_posix(s)
    if not norm:
        return False, "", "empty_glob"
    for seg in norm.split("/"):
        if seg in ("", ".", ".."):
            return False, "", "path_traversal"
        if "**" in seg and seg != "**":
            return False, "", f"invalid_double_star_segment:{seg}"
    return True, norm, ""


# ---------------------------------------------------------------------------
# Frozen API #1 & #2: Status & Toggle / Policy Control
# ---------------------------------------------------------------------------

def get_ultracode_status(
    cid: str = "",
    root: str = "",
    *,
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Return complete JSON-serializable UltraCode state snapshot and compact telemetry."""
    uc_cfg = ace_common.load_ultracode_config(config_path)
    eff_limit = max(1, min(100, int(limit or 10)))
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)

    session: dict[str, Any] | None = None
    if cid:
        session, _ = _hydrate_or_load_ultracode_session(
            cid,
            uc_cfg=uc_cfg,
            repo_root=root,
            state_db=st_p,
            ace_db=ace_p,
            create_if_missing=False,
        )

    eff_root = root or (str(session.get("repo_root") or "") if session else "")
    repo_id = ""
    if eff_root and os.path.isdir(eff_root):
        repo_id, _ = ace_common.ace_repo_id(eff_root)
    elif session and session.get("repo_id"):
        repo_id = str(session["repo_id"])

    mission: dict[str, Any] | None = None
    workstreams: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    reviews: list[dict[str, Any]] = []

    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            if session is None:
                if repo_id:
                    cur = con.execute(
                        "SELECT * FROM ultracode_sessions WHERE repo_id = ? ORDER BY updated_at DESC LIMIT 1",
                        (repo_id,),
                    )
                else:
                    cur = con.execute("SELECT * FROM ultracode_sessions ORDER BY updated_at DESC LIMIT 1")
                session = _row_to_dict(cur, cur.fetchone())
                if session and not repo_id and session.get("repo_id"):
                    repo_id = str(session["repo_id"])

            # Load active mission
            mid = str(session.get("mission_id") or "") if session else ""
            if mid:
                m_cur = con.execute("SELECT * FROM ultracode_missions WHERE mission_id = ?", (mid,))
                mission = _row_to_dict(m_cur, m_cur.fetchone())
            if mission is None:
                if cid:
                    m_cur = con.execute(
                        "SELECT * FROM ultracode_missions WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
                        "AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
                        (cid, repo_id),
                    )
                elif repo_id:
                    m_cur = con.execute(
                        "SELECT * FROM ultracode_missions WHERE repo_id = ? AND status = 'active' "
                        "ORDER BY updated_at DESC LIMIT 1",
                        (repo_id,),
                    )
                else:
                    m_cur = con.execute(
                        "SELECT * FROM ultracode_missions WHERE status = 'active' ORDER BY updated_at DESC LIMIT 1"
                    )
                mission = _row_to_dict(m_cur, m_cur.fetchone())

            # Load workstreams
            if cid:
                w_cur = con.execute(
                    "SELECT * FROM ultracode_workstreams WHERE cid = ? OR (repo_id != '' AND repo_id = ?) "
                    "ORDER BY wave ASC, updated_at DESC LIMIT ?",
                    (cid, repo_id, eff_limit),
                )
            elif repo_id:
                w_cur = con.execute(
                    "SELECT * FROM ultracode_workstreams WHERE repo_id = ? ORDER BY wave ASC, updated_at DESC LIMIT ?",
                    (repo_id, eff_limit),
                )
            else:
                w_cur = con.execute(
                    "SELECT * FROM ultracode_workstreams ORDER BY wave ASC, updated_at DESC LIMIT ?",
                    (eff_limit,),
                )
            for row in w_cur.fetchall():
                d = _row_to_dict(w_cur, row)
                if d:
                    workstreams.append(d)

            # Load hypotheses
            if cid:
                h_cur = con.execute(
                    "SELECT * FROM ultracode_hypotheses WHERE cid = ? OR (repo_id != '' AND repo_id = ?) "
                    "ORDER BY updated_at DESC LIMIT ?",
                    (cid, repo_id, eff_limit),
                )
            elif repo_id:
                h_cur = con.execute(
                    "SELECT * FROM ultracode_hypotheses WHERE repo_id = ? ORDER BY updated_at DESC LIMIT ?",
                    (repo_id, eff_limit),
                )
            else:
                h_cur = con.execute(
                    "SELECT * FROM ultracode_hypotheses ORDER BY updated_at DESC LIMIT ?",
                    (eff_limit,),
                )
            for row in h_cur.fetchall():
                d = _row_to_dict(h_cur, row)
                if d:
                    hypotheses.append(d)

            # Load reviews
            if cid:
                r_cur = con.execute(
                    "SELECT * FROM ultracode_reviews WHERE cid = ? OR (repo_id != '' AND repo_id = ?) "
                    "ORDER BY created_at DESC LIMIT ?",
                    (cid, repo_id, eff_limit),
                )
            elif repo_id:
                r_cur = con.execute(
                    "SELECT * FROM ultracode_reviews WHERE repo_id = ? ORDER BY created_at DESC LIMIT ?",
                    (repo_id, eff_limit),
                )
            else:
                r_cur = con.execute(
                    "SELECT * FROM ultracode_reviews ORDER BY created_at DESC LIMIT ?",
                    (eff_limit,),
                )
            for row in r_cur.fetchall():
                d = _row_to_dict(r_cur, row)
                if d:
                    reviews.append(d)
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    criteria_list = _json_loads_list(mission.get("acceptance_criteria_json")) if mission else []
    criteria_total = len(criteria_list)
    criteria_done = sum(1 for c in criteria_list if isinstance(c, dict) and bool(c.get("verified")))
    active_ws = sum(1 for w in workstreams if w.get("status") in ("planned", "running", "blocked"))
    active_hyps = sum(1 for h in hypotheses if h.get("status") == "active")

    eff_tier = str(uc_cfg.get("pinned_tier") or "") or (str(session.get("tier") or "T0") if session else "T0")
    telemetry = {
        "tier": eff_tier if eff_tier in VALID_TIERS else "T0",
        "tier_score": int(session.get("tier_score") or 0) if session else 0,
        "pinned_tier": str(uc_cfg.get("pinned_tier") or ""),
        "mission_id": str(mission.get("mission_id") or "") if mission else "",
        "mission_goal": str(mission.get("original_goal") or "") if mission else "",
        "criteria_done": criteria_done,
        "criteria_total": criteria_total,
        "active_workstreams": active_ws,
        "active_hypotheses": active_hyps,
        "reviews_count": len(reviews),
        "oscillation_count": int(session.get("oscillation_count") or 0) if session else 0,
        "reread_thrash_count": int(session.get("reread_thrash_count") or 0) if session else 0,
        "consecutive_errors": int(session.get("consecutive_errors") or 0) if session else 0,
        "pivot_required": bool(session.get("pivot_required")) if session else False,
        "pivot_reason": str(session.get("pivot_reason") or "") if session else "",
        "blind_spot_audit_count": int(session.get("blind_spot_audit_count") or 0) if session else 0,
    }

    return {
        "ok": True,
        "version": ace_common.ACE_VERSION,
        "enabled": bool(uc_cfg["enabled"]),
        "config": uc_cfg,
        "session": session,
        "mission": mission,
        "workstreams": workstreams,
        "hypotheses": hypotheses,
        "reviews": reviews,
        "telemetry": telemetry,
    }


def set_ultracode_enabled(
    enabled: bool,
    *,
    pinned_tier: str | None = None,
    max_tier: str | None = None,
    policy_updates: dict[str, Any] | None = None,
    updated_by: str = "cli",
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Toggle UltraCode and/or update UltraCode policy atomically (strict SEC-12A/12B enforcement)."""
    if policy_updates is not None:
        if not isinstance(policy_updates, dict):
            return {"ok": False, "error": "policy_updates must be a dict."}
        forb = _check_forbidden_sec12_dicts(policy_updates)
        if forb is not None:
            return {"ok": False, "error": forb["reason"]}

    cur = ace_common.load_ultracode_config(config_path)
    cur["enabled"] = bool(enabled)

    if pinned_tier is not None:
        pt = str(pinned_tier).strip().upper()
        if pt in ("", "AUTO", "NONE"):
            cur["pinned_tier"] = ""
        elif pt in VALID_TIERS:
            cur["pinned_tier"] = pt
        else:
            return {"ok": False, "error": f"Invalid pinned_tier {pinned_tier!r}; expected '', 'auto', or T0..T3."}

    if max_tier is not None:
        mt = str(max_tier).strip().upper()
        if mt not in VALID_TIERS:
            return {"ok": False, "error": f"Invalid max_tier {max_tier!r}; expected T0..T3."}
        cur["max_tier"] = mt

    allowed_policy_keys = {
        "auto_complexity_routing",
        "max_tier",
        "pinned_tier",
        "context_pack_max_bytes",
        "pre_inv_max_bytes",
        "combined_pre_inv_max_bytes",
        "anti_thrash_enabled",
        "oscillation_window",
        "reread_thrash_threshold",
        "blind_spot_audit_enabled",
        "max_blind_spot_audits_per_turn",
        "workstream_lock_enforcement",
        "smart_subagent_routing",
    }
    if policy_updates:
        for k, v in policy_updates.items():
            if k in allowed_policy_keys and v is not None:
                if k == "pinned_tier" and str(v).strip().upper() in ("AUTO", "NONE"):
                    cur[k] = ""
                else:
                    cur[k] = v

    cur["never_elevate_permissions"] = True
    cur["config_epoch"] = int(cur.get("config_epoch") or 1) + 1
    cur["updated_at"] = int(time.time())
    cur["updated_by"] = str(updated_by or "cli").strip()[:64] or "cli"

    saved = _persist_ultracode_dual_store(
        cur,
        updated_by=cur["updated_by"],
        config_path=config_path,
        state_db=state_db,
        ace_db=ace_db,
    )
    return {
        "ok": True,
        "enabled": saved["enabled"],
        "config_epoch": saved["config_epoch"],
        "ultracode": saved,
    }


# ---------------------------------------------------------------------------
# Frozen API #3: Pure 32-Bit Integer Complexity Classifier (§4.1 Parity)
# ---------------------------------------------------------------------------

def _is_ascii_ident_char(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "_"


def _is_ident_seg(part: str) -> bool:
    return (
        bool(part)
        and (("a" <= part[0] <= "z") or part[0] == "_")
        and all(_is_ascii_ident_char(c) for c in part)
        and any("a" <= c <= "z" for c in part)
    )


def _has_src_ext(cand: str) -> bool:
    return any(
        cand.endswith(ext) and len(cand) > len(ext) and cand[-(len(ext) + 1)] not in "/\\."
        for ext in _SRC_EXTS
    )


def _is_qualified_ident(tok: str) -> bool:
    if not tok:
        return False
    if "::" in tok:
        parts = tok.split("::")
        if len(parts) >= 2 and all(_is_ident_seg(p) for p in parts):
            return True
    if "." in tok and not tok.startswith(".") and not tok.endswith("."):
        parts = tok.split(".")
        if len(parts) >= 2 and all(_is_ident_seg(p) for p in parts):
            return True
    if tok.count("_") >= 2 and _is_ident_seg(tok):
        return True
    return False


def _line_is_req_item(line: str) -> bool:
    s = line.lstrip(" \t\r\v\f")
    if len(s) < 3:
        return False
    if s[0] in ("-", "*", "+", "\u2022") and s[1] in (" ", "\t"):
        return bool(s[2:].strip(" \t\r\n"))
    i = 0
    n = len(s)
    while i < n and "0" <= s[i] <= "9":
        i += 1
    if i > 0 and i + 2 < n and s[i] in (".", ")") and s[i + 1] in (" ", "\t"):
        return bool(s[i + 2:].strip(" \t\r\n"))
    return False


def _split_ascii_ws(text: str) -> list[str]:
    out: list[str] = []
    cur_start = -1
    for idx, ch in enumerate(text):
        if ch in " \t\r\n\v\f":
            if cur_start >= 0:
                out.append(text[cur_start:idx])
                cur_start = -1
        else:
            if cur_start < 0:
                cur_start = idx
    if cur_start >= 0:
        out.append(text[cur_start:])
    return out


def classify_complexity(
    prompt: str,
    *,
    cid: str = "",
    root: str = "",
    repo_file_count: int = 0,
    distinct_modules: int = 0,
    cached_max_impact: int = 0,
    active_workstreams: int = 0,
    consecutive_errors: int = 0,
    oscillation_count: int = 0,
    reread_thrash_count: int = 0,
    prev_tier: str = "",
    dwell_turns: int = 0,
    pinned_tier: str = "",
    max_tier: str = "T3",
    auto_complexity_routing: bool = True,
    has_active_mission: bool = False,
    is_new_prompt: bool = True,
    edited_files_count: int = 0,
    pivot_required: bool = False,
    reread_thrash_threshold: int = 3,
) -> dict[str, Any]:
    """Deterministic pure-integer T0/T1/T2/T3 complexity classifier (100% parity with C++20 §4.1)."""
    del cid, root  # Pure classifier; never performs cold filesystem/graph I/O!
    raw_prefix = str(prompt or "").encode("utf-8", errors="ignore")[:4096]
    text_low = raw_prefix.decode("utf-8", errors="ignore").lower()

    tokens_raw = _split_ascii_ws(text_low)
    word_count = len(tokens_raw)
    w_pts = 12 if word_count >= 180 else (8 if word_count >= 80 else (4 if word_count >= 35 else 0))

    req_items = sum(1 for ln in text_low.splitlines() if _line_is_req_item(ln))
    r_pts = 12 if req_items >= 5 else (8 if req_items >= 3 else (4 if req_items == 2 else 0))
    s_struct = max(w_pts, r_pts)

    seen_refs: set[str] = set()
    seen_files: set[str] = set()
    for raw_t in tokens_raw:
        tok = raw_t.strip(_TOKEN_STRIP_CHARS)
        if not tok:
            continue
        is_url = tok.startswith(("http://", "https://", "ui://"))
        tok_eff = tok
        has_src_ext = (not is_url) and _has_src_ext(tok_eff)
        if not has_src_ext and len(tok_eff) > 1 and tok_eff.endswith("."):
            tok_eff = tok_eff.rstrip(".")
            if not tok_eff:
                continue
            has_src_ext = (not is_url) and _has_src_ext(tok_eff)
        has_path_sep = False
        if not is_url and ("/" in tok_eff or "\\" in tok_eff):
            parts_sep = [p for p in re.split(r"[/\\]", tok_eff) if p]
            if len(parts_sep) >= 2:
                has_path_sep = True
        if has_src_ext or has_path_sep:
            seen_files.add(tok_eff)
            seen_refs.add(tok_eff)
        elif _is_qualified_ident(tok_eff):
            seen_refs.add(tok_eff)

    ref_count = len(seen_refs)
    mentioned_files = len(seen_files)
    s_refs = 12 if ref_count >= 7 else (9 if ref_count >= 4 else (5 if ref_count >= 2 else 0))

    m1 = any(st in text_low for st in _I1_STEMS)
    m2 = any(st in text_low for st in _I2_STEMS)
    m3 = any(st in text_low for st in _I3_STEMS)
    m4 = any(st in text_low for st in _I4_STEMS)
    m5 = any(st in text_low for st in _I5_STEMS)
    explicit_parallel_intent = m4
    matched_deep = int(m1) + int(m2) + int(m3) + int(m4)
    s_intent = min(
        31,
        (14 * int(m1) + 16 * int(m2) + 14 * int(m3) + 14 * int(m4))
        + (6 if matched_deep >= 2 else 0)
        + (9 if (matched_deep == 0 and m5) else 0),
    )

    is_trivial = (matched_deep == 0) and any(st in text_low for st in _TRIVIAL_STEMS)
    first_word = tokens_raw[0].strip(_TOKEN_STRIP_CHARS + ".") if tokens_raw else ""
    has_qa_mutation = any(st in text_low for st in _QA_MUTATION_STEMS)
    is_short_qa = (
        word_count > 0
        and word_count <= 30
        and (not has_qa_mutation)
        and (("?" in text_low) or (first_word in _QA_FIRST_WORDS))
    )
    s_damp = max(-25, (-15 if is_trivial else 0) + (-18 if is_short_qa else 0))

    s_prompt = max(0, min(55, s_struct + s_refs + s_intent + s_damp))
    if word_count <= 18 and ref_count <= 1 and req_items == 0 and matched_deep == 0:
        s_prompt = min(s_prompt, 10)

    # B. Topology (O(1) cached)
    rfc = max(0, int(repo_file_count or 0))
    dmod = max(0, int(distinct_modules or 0))
    cimp = max(0, int(cached_max_impact or 0))
    repo_file_pts = 0 if rfc < 10 else (4 if rfc <= 49 else (8 if rfc <= 299 else 12))
    module_spread_pts = 0 if dmod <= 1 else (6 if dmod == 2 else 12)
    blast_radius_pts = 0 if cimp <= 3 else (3 if cimp <= 10 else 6)
    s_topology = min(30, repo_file_pts + module_spread_pts + blast_radius_pts)

    if s_prompt <= 12:
        s_topology_eff = s_topology // 4
    elif s_prompt <= 24:
        s_topology_eff = s_topology // 2
    else:
        s_topology_eff = s_topology

    # C. Runtime signals
    cerr = max(0, int(consecutive_errors or 0))
    osc = max(0, int(oscillation_count or 0))
    rr = max(0, int(reread_thrash_count or 0))
    rr_thr = max(2, int(reread_thrash_threshold or 3))
    err_pts = 0 if cerr == 0 else (5 if cerr == 1 else (12 if cerr == 2 else 18))
    osc_pts = min(15, osc * 10)
    reread_pts = 5 if rr >= rr_thr else 0
    s_runtime = min(25, err_pts + osc_pts + reread_pts)

    score = max(0, min(100, s_prompt + s_topology_eff + s_runtime))

    # D. Tier mapping, T3 parallelizability gate, max_tier clamp & hysteresis
    aws = max(0, int(active_workstreams or 0))
    t3_parallel_ok = (dmod >= 3) or (mentioned_files >= 4) or explicit_parallel_intent or (aws >= 2)
    if score <= 24:
        raw_tier = "T0"
    elif score <= 49:
        raw_tier = "T1"
    elif score <= 74:
        raw_tier = "T2"
    else:
        raw_tier = "T3" if t3_parallel_ok else "T2"

    mt_norm = str(max_tier or "T3").strip().upper()
    if mt_norm not in VALID_TIERS:
        mt_norm = "T3"
    mt_rank = _TIER_RANK[mt_norm]
    if _TIER_RANK[raw_tier] > mt_rank:
        raw_tier = mt_norm

    pt_norm = str(pinned_tier or "").strip().upper()
    dwell_in = max(0, int(dwell_turns or 0))
    hysteresis_held = False
    next_dwell = dwell_in

    if pt_norm in VALID_TIERS:
        tier = pt_norm
        next_dwell = 0
        hysteresis_held = False
    elif not auto_complexity_routing:
        tier = _RANK_TIER[min(_TIER_RANK["T2"], mt_rank)]
        next_dwell = 0
    else:
        pv_norm = str(prev_tier or "").strip().upper()
        if (is_new_prompt and not has_active_mission) or (pv_norm not in VALID_TIERS):
            tier = raw_tier
            next_dwell = 0
        else:
            raw_r = _TIER_RANK[raw_tier]
            eff_pv_r = min(_TIER_RANK[pv_norm], mt_rank)
            eff_pv_norm = _RANK_TIER[eff_pv_r]
            if raw_r > eff_pv_r:
                # Immediate 0-turn promotion
                tier = raw_tier
                next_dwell = 0
            elif raw_r == eff_pv_r:
                tier = eff_pv_norm
                next_dwell = dwell_in + 1
            else:
                # Sticky demotion (-10 pt deadband + dwell_turns >= 2)
                can_demote = False
                demoted = eff_pv_norm
                if eff_pv_norm == "T3":
                    if score < 65 and aws == 0 and cerr == 0 and dwell_in >= 2:
                        can_demote = True
                        demoted = "T2"
                elif eff_pv_norm == "T2":
                    if score < 40 and cerr == 0 and (not pivot_required) and dwell_in >= 2:
                        can_demote = True
                        demoted = "T1"
                elif eff_pv_norm == "T1":
                    if score < 15 and int(edited_files_count or 0) == 0 and cerr == 0 and dwell_in >= 2:
                        can_demote = True
                        demoted = "T0"
                if can_demote:
                    tier = demoted
                    next_dwell = 0
                else:
                    tier = eff_pv_norm
                    next_dwell = dwell_in + 1
                    hysteresis_held = True
            if _TIER_RANK[tier] > mt_rank:
                tier = mt_norm

    return {
        "tier": tier,
        "raw_tier": raw_tier,
        "score": score,
        "s_prompt": s_prompt,
        "s_topology": s_topology,
        "s_topology_eff": s_topology_eff,
        "s_runtime": s_runtime,
        "t3_parallel_ok": t3_parallel_ok,
        "hysteresis_held": hysteresis_held,
        "dwell_turns": next_dwell,
        "signals": {
            "word_count": word_count,
            "req_items": req_items,
            "ref_count": ref_count,
            "mentioned_files": mentioned_files,
            "s_struct": s_struct,
            "s_refs": s_refs,
            "s_intent": s_intent,
            "s_damp": s_damp,
            "matched_deep": matched_deep,
            "explicit_parallel_intent": explicit_parallel_intent,
            "i1": m1,
            "i2": m2,
            "i3": m3,
            "i4": m4,
            "i5": m5,
        },
    }


# ---------------------------------------------------------------------------
# Frozen API #4: One-Shot Grounded `build_context_pack` (<= 8,400 B, 0 Spills)
# ---------------------------------------------------------------------------

_QUERY_IDENT_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*|\.[A-Za-z_][A-Za-z0-9_]*)+|[A-Za-z][a-z]+[A-Z][A-Za-z0-9_]*|[a-z]+_[a-z0-9_]+)\b")
_QUERY_STOP_WORDS: frozenset[str] = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "where",
    "what", "why", "how", "fix", "add", "update", "check", "test", "code", "file",
})


def _extract_candidate_symbols(query: str, target_symbols: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for sym in (target_symbols or []):
        s = str(sym or "").strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    if query:
        for m in _QUERY_IDENT_RE.findall(query):
            if m.lower() not in seen and m.lower() not in _QUERY_STOP_WORDS and len(m) >= 3:
                seen.add(m.lower())
                out.append(m)
            if len(out) >= 6:
                break
        if not out:
            for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", query):
                if w.lower() not in seen and w.lower() not in _QUERY_STOP_WORDS:
                    seen.add(w.lower())
                    out.append(w)
                    if len(out) >= 4:
                        break
    return out[:6]


def _get_or_create_fts_engine(canon_root: str) -> Any | None:
    try:
        cached = ace_common.get_repo_cache_slot(canon_root, ace_common.SLOT_FTS_ENGINE)
        if cached is not None:
            return cached
        import ace_fts
        eng = ace_fts.AceFtsEngine()
        ace_common.set_repo_cache_slot(canon_root, ace_common.SLOT_FTS_ENGINE, eng)
        return eng
    except Exception:
        return None


def build_context_pack(
    root: str,
    *,
    query: str = "",
    target_symbols: list[str] | None = None,
    focus_files: list[str] | None = None,
    cid: str = "",
    tier: str = "T2",
    max_bytes: int = _MAX_CONTEXT_PACK_BYTES,
    ace_db: str | None = None,
    state_db: str | None = None,
) -> dict[str, Any]:
    """One-shot deterministic 6-section grounded context pack strictly <= 8,400 B (0 spills)."""
    t0 = time.perf_counter()
    if not root or not os.path.isdir(root):
        return {
            "ok": False,
            "error": f"root does not exist or is not a directory: {root}",
            "text": "",
            "bytes": 0,
            "tier": str(tier or "T2"),
            "symbols_resolved": [],
            "next_reads": [],
            "sections_bytes": {},
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    budget = min(max(2048, int(max_bytes or _MAX_CONTEXT_PACK_BYTES)), _MAX_CONTEXT_PACK_BYTES)
    norm_tier = str(tier or "T2").strip().upper()
    if norm_tier not in VALID_TIERS:
        norm_tier = "T2"
    repo_id, canon_root = ace_common.ace_repo_id(root)
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)

    # Gather state from ace_state.db (mission, session, invariants, admin decisions/checkpoints, hypotheses, workstreams)
    mission: dict[str, Any] | None = None
    sess: dict[str, Any] | None = None
    invariants: list[str] = []
    decisions: list[str] = []
    checkpoints: list[str] = []
    hyps: list[str] = []
    ws_locks: list[str] = []

    if cid:
        sess, _ = _hydrate_or_load_ultracode_session(
            cid, repo_root=canon_root, state_db=st_p, ace_db=ace_p, create_if_missing=False
        )

    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=True)
        try:
            if cid:
                m_cur = con.execute(
                    "SELECT * FROM ultracode_missions WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
                    "AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
                    (cid, repo_id),
                )
            else:
                m_cur = con.execute(
                    "SELECT * FROM ultracode_missions WHERE repo_id = ? AND status = 'active' "
                    "ORDER BY updated_at DESC LIMIT 1",
                    (repo_id,),
                )
            mission = _row_to_dict(m_cur, m_cur.fetchone())

            for k, kind, val in con.execute(
                "SELECT key, kind, value FROM repo_knowledge WHERE repo_id = ? "
                "ORDER BY CASE kind WHEN 'invariant' THEN 1 WHEN 'hotspot' THEN 2 WHEN 'contract' THEN 3 ELSE 4 END, "
                "verified_at DESC LIMIT 6",
                (repo_id,),
            ).fetchall():
                invariants.append(f"- [{kind}] {k}: {str(val)[:140]}")

            for did, title, choice in con.execute(
                "SELECT decision_id, title, choice FROM admin_decisions "
                "WHERE status = 'active' AND (repo_id = ? OR (? != '' AND cid = ?)) "
                "ORDER BY created_at DESC LIMIT 4",
                (repo_id, cid, cid),
            ).fetchall():
                decisions.append(f"- {did}: {str(title)[:60]} -> {str(choice)[:60]}")

            for ckid, lbl, st_c in con.execute(
                "SELECT checkpoint_id, label, status FROM admin_checkpoints "
                "WHERE status != 'pruned' AND (repo_id = ? OR (? != '' AND cid = ?)) "
                "ORDER BY created_at DESC LIMIT 3",
                (repo_id, cid, cid),
            ).fetchall():
                checkpoints.append(f"{ckid}({lbl}:{st_c})")

            for hid, hst, stmt in con.execute(
                "SELECT hyp_id, status, statement FROM ultracode_hypotheses "
                "WHERE status IN ('active','refuted') AND (repo_id = ? OR (? != '' AND cid = ?)) "
                "ORDER BY updated_at DESC LIMIT 4",
                (repo_id, cid, cid),
            ).fetchall():
                hyps.append(f"- {hid}[{hst}]: {str(stmt)[:110]}")

            for wid, wname, wave, wmode, wstat, wglobs in con.execute(
                "SELECT workstream_id, name, wave, mode, status, write_globs_json FROM ultracode_workstreams "
                "WHERE status IN ('planned','running','blocked') AND repo_id = ? "
                "ORDER BY wave ASC, updated_at DESC LIMIT 6",
                (repo_id,),
            ).fetchall():
                gl = ",".join(str(x) for x in _json_loads_list(wglobs)[:3]) or "ro"
                ws_locks.append(f"- {wid}({wname},w{wave},{wmode},{wstat}): {gl}")
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    # --- P0: Mission Anchor & Tier (900 B nominal) ---
    p0_lines = [f"# UltraCode Context Pack (tier={norm_tier} | repo={os.path.basename(canon_root) or canon_root})"]
    if mission:
        crit = _json_loads_list(mission.get("acceptance_criteria_json"))
        done_c = sum(1 for c in crit if isinstance(c, dict) and c.get("verified"))
        p0_lines.append(
            f"- Mission `{mission['mission_id']}` ({done_c}/{len(crit)} verified): {str(mission.get('original_goal') or '')[:240]}"
        )
        unchecked = [
            f"{c.get('id', '?')}:{str(c.get('text') or '')[:70]}"
            for c in crit
            if isinstance(c, dict) and not c.get("verified")
        ]
        if unchecked:
            p0_lines.append("- Pending criteria: " + "; ".join(unchecked[:4]))
        nneg = [str(x)[:70] for x in _json_loads_list(mission.get("non_negotiables_json"))[:3]]
        if nneg:
            p0_lines.append("- Non-negotiables: " + "; ".join(nneg))
    elif query:
        p0_lines.append(f"- Query focus: {str(query).strip()[:220]}")
    if sess and int(sess.get("pivot_required") or 0) == 1:
        p0_lines.append(f"- PIVOT ACTIVE: {sess.get('pivot_reason') or 'thrash_detected'}")
    p0_text = _clamp_text("\n".join(p0_lines), 900)

    # --- P1: Repo Topology & Verify Cmd (1,100 B nominal) ---
    p1_lines = ["## P1 Topology & Verification"]
    verify_cmd = ""
    try:
        import ace_admin
        tc = ace_admin.detect_verify_toolchain(canon_root, ace_db=str(ace_p))
        if isinstance(tc, dict) and tc.get("cmd"):
            verify_cmd = str(tc["cmd"])
            p1_lines.append(f"- Verify: `{verify_cmd}` ({tc.get('kind', '')}, {tc.get('source', '')})")
    except Exception:
        pass

    world_used = False
    if ace_p.is_file():
        try:
            wm = ace_common.query_world_model(
                canon_root, query=query or "", max_bytes=650, state_db_path=ace_p
            )
            if isinstance(wm, dict) and wm.get("found") and wm.get("summary_md"):
                p1_lines.append(_clamp_text(str(wm["summary_md"]).strip(), 650))
                world_used = True
        except Exception:
            world_used = False

    if not world_used:
        try:
            _, walked = ace_common.get_fast_repo_fingerprint(canon_root)
            top_dirs: dict[str, int] = {}
            for rel_f, _mt, _sz in walked:
                top = rel_f.split("/", 1)[0] if "/" in rel_f else "."
                top_dirs[top] = top_dirs.get(top, 0) + 1
            top_disp = ", ".join(
                f"{k}({v})" for k, v in sorted(top_dirs.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
            )
            git_head = ace_common.read_git_head_fast(canon_root) or "none"
            p1_lines.append(f"- Files: {len(walked)} | git={git_head} | top_dirs: {top_disp or 'empty'}")
        except Exception:
            p1_lines.append(f"- Root: `{canon_root}`")
    p1_text = _clamp_text("\n".join(p1_lines), 1_100)

    # --- Gather P2 (Graph) & P3 (FTS) raw data before slack allocation ---
    cand_syms = _extract_candidate_symbols(query, target_symbols)
    norm_focus = [_norm_rel_posix(f, canon_root) for f in (focus_files or []) if str(f or "").strip()]
    symbols_resolved: list[str] = []
    seen_sym_low: set[str] = set()
    graph_files_seen: set[str] = set()
    next_reads: list[str] = []
    seen_reads: set[str] = set()

    def _add_read(item: str) -> None:
        s = str(item or "").strip()
        if s and s.lower() not in seen_reads:
            seen_reads.add(s.lower())
            next_reads.append(s)

    for nf in norm_focus[:6]:
        _add_read(nf)

    p2_raw_blocks: list[str] = []
    try:
        import ace_graph
        geng = ace_graph._get_engine()
        focus_abs = [
            os.path.join(canon_root, f.replace("/", os.sep))
            for f in norm_focus[:8]
            if os.path.isfile(os.path.join(canon_root, f.replace("/", os.sep)))
        ]
        geng.sync(canon_root, focus_paths=focus_abs or None)

        # If no candidate symbols yet, pull top definitions from focus_files
        if not cand_syms and norm_focus:
            for nf in norm_focus[:3]:
                nds = geng.query_nodes(canon_root, target="", path_prefix=nf, limit=4)
                for nd in nds:
                    qn = str(nd.get("qualname") or nd.get("name") or "").strip()
                    if qn and qn.lower() not in seen_sym_low:
                        cand_syms.append(qn)
                        break

        g_depth = 1 if norm_tier == "T1" else 2
        for sym in cand_syms[:3]:
            nds = geng.query_nodes(canon_root, target=sym, limit=3)
            if not nds:
                continue
            nd0 = nds[0]
            qn = str(nd0.get("qualname") or nd0.get("name") or sym)
            f_rel = str(nd0.get("file") or "")
            if qn.lower() not in seen_sym_low:
                seen_sym_low.add(qn.lower())
                symbols_resolved.append(qn)
            if f_rel:
                graph_files_seen.add(f_rel.lower())
                _add_read(f"{f_rel}::{qn}")
            dos = geng.dossier(canon_root, target=sym, path=f_rel or None, limit=6, depth=g_depth)
            if dos and not dos.startswith("NOT FOUND"):
                p2_raw_blocks.append(_clamp_text(dos.strip(), 1_400))
            imp = geng.impact(canon_root, target=sym, path=f_rel or None, depth=2)
            if imp and not imp.startswith("NOT FOUND"):
                imp_lines = [ln for ln in imp.splitlines() if ln.strip()][:10]
                p2_raw_blocks.append(_clamp_text("\n".join(imp_lines), 650))

        if len(symbols_resolved) >= 2:
            try:
                pth = geng.query_path(canon_root, symbols_resolved[0], symbols_resolved[1], max_depth=4, max_paths=1)
                if isinstance(pth, dict) and pth.get("paths"):
                    p2_raw_blocks.append(
                        f"PATH {symbols_resolved[0]} -> {symbols_resolved[1]}: {json.dumps(pth['paths'][0], ensure_ascii=False)[:320]}"
                    )
            except Exception:
                pass
    except Exception:
        pass

    # --- P3: Deduplicated Structural FTS5 Hits (1,600 B nominal) ---
    p3_lines = ["## P3 Structural FTS Hits"]
    fts_query = str(query or "").strip() or (cand_syms[0] if cand_syms else "")
    if fts_query:
        fts = _get_or_create_fts_engine(canon_root)
        if fts is not None:
            try:
                # Extract crisp search token(s) if query is a long natural-language sentence
                q_eff = fts_query
                if len(q_eff) > 64 or " " in q_eff:
                    if cand_syms:
                        q_eff = cand_syms[0]
                    else:
                        words = [w for w in re.findall(r"[A-Za-z0-9_]{3,}", q_eff) if w.lower() not in _QUERY_STOP_WORDS]
                        q_eff = words[0] if words else q_eff[:48]
                raw_fts = fts.search(canon_root, q_eff, limit=12, context=0, max_chars=1_500)
                kept_hits = 0
                for ln in raw_fts.splitlines():
                    if ln.startswith("GREP "):
                        p3_lines.append(ln)
                        continue
                    if ln == "--" or not ln.strip():
                        continue
                    f_part = ln.split(":", 1)[0].strip().replace("\\", "/")
                    if f_part and f_part.lower() not in graph_files_seen:
                        _add_read(f_part)
                    p3_lines.append(ln)
                    kept_hits += 1
                    if kept_hits >= 14:
                        break
            except Exception:
                pass
    p3_text = _clamp_text("\n".join(p3_lines), 1_600) if len(p3_lines) > 1 else ""

    # --- P4: Fresh Invariants + Active Decisions + Checkpoints + Hypotheses + Workstream Locks (1,200 B nominal) ---
    p4_lines = ["## P4 Invariants, Decisions, Hypotheses & Locks"]
    if invariants:
        p4_lines.append("Invariants:")
        p4_lines.extend(invariants[:4])
    if decisions:
        p4_lines.append("Admin Decisions:")
        p4_lines.extend(decisions[:3])
    if checkpoints:
        p4_lines.append("Checkpoints: " + ", ".join(checkpoints[:3]))
    if hyps:
        p4_lines.append("Hypotheses:")
        p4_lines.extend(hyps[:3])
    if ws_locks:
        p4_lines.append("Workstreams:")
        p4_lines.extend(ws_locks[:4])
    p4_text = _clamp_text("\n".join(p4_lines), 1_200) if len(p4_lines) > 1 else ""

    # --- P5: Actionable next_reads Manifest (800 B nominal) ---
    p5_lines = ["## P5 Next Reads"]
    for nr in next_reads[:10]:
        p5_lines.append(f"- `{nr}`")
    if verify_cmd:
        p5_lines.append(f"- Verify after edits: `{verify_cmd}`")
    p5_text = _clamp_text("\n".join(p5_lines), 800) if len(p5_lines) > 1 else ""

    # --- P2: Graph section absorbs unused slack from P0/P1/P3/P4/P5 while staying <= budget! ---
    non_p2 = [s for s in (p0_text, p1_text, p3_text, p4_text, p5_text) if s]
    non_p2_bytes = sum(_utf8_len(s) for s in non_p2) + 2 * (len(non_p2) + 1)
    p2_cap = max(600, budget - non_p2_bytes)
    if p2_raw_blocks:
        p2_joined = "## P2 Semantic Graph Dossier & Impact\n" + "\n---\n".join(p2_raw_blocks)
        p2_text = _clamp_text(p2_joined, p2_cap)
    else:
        p2_text = ""

    ordered_sections = [
        ("P0", p0_text),
        ("P1", p1_text),
        ("P2", p2_text),
        ("P3", p3_text),
        ("P4", p4_text),
        ("P5", p5_text),
    ]
    non_empty = [(k, v) for k, v in ordered_sections if v]
    full_text = "\n\n".join(v for _, v in non_empty)
    if _utf8_len(full_text) > budget:
        full_text = _clamp_text(full_text, budget)

    sections_bytes = {k: _utf8_len(v) for k, v in ordered_sections}
    return {
        "ok": True,
        "text": full_text,
        "bytes": _utf8_len(full_text),
        "tier": norm_tier,
        "symbols_resolved": symbols_resolved,
        "next_reads": next_reads[:10],
        "sections_bytes": sections_bytes,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


# ---------------------------------------------------------------------------
# Frozen API #5 & #6: Durable Mission Anchor
# ---------------------------------------------------------------------------

def _normalize_criteria(raw: list[Any] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for idx, item in enumerate(raw[:8], 1):
        if isinstance(item, dict):
            txt = str(item.get("text") or item.get("criterion") or "").strip()[:200]
            if not txt:
                continue
            cid_item = str(item.get("id") or f"c{idx}").strip()[:16]
            out.append({
                "id": cid_item,
                "text": txt,
                "verified": bool(item.get("verified", False)),
                "verify_ref": str(item.get("verify_ref") or "").strip()[:120],
            })
        else:
            txt = str(item or "").strip()[:200]
            if txt:
                out.append({"id": f"c{idx}", "text": txt, "verified": False, "verify_ref": ""})
    return out


def _compute_mission_sha(mission: dict[str, Any]) -> str:
    payload = {
        "mission_id": mission["mission_id"],
        "original_goal": mission["original_goal"],
        "acceptance_criteria_json": mission["acceptance_criteria_json"],
        "non_negotiables_json": mission["non_negotiables_json"],
        "completed_milestones_json": mission["completed_milestones_json"],
        "active_risks_json": mission["active_risks_json"],
        "status": mission["status"],
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _save_mission_dual(
    mission: dict[str, Any],
    *,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> None:
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    sql = """
        INSERT INTO ultracode_missions(
            mission_id, cid, root_cid, repo_id, repo_root, original_goal,
            acceptance_criteria_json, non_negotiables_json, completed_milestones_json,
            active_risks_json, revisions_json, status, anchor_sha256, created_at, updated_at
        ) VALUES (
            :mission_id, :cid, :root_cid, :repo_id, :repo_root, :original_goal,
            :acceptance_criteria_json, :non_negotiables_json, :completed_milestones_json,
            :active_risks_json, :revisions_json, :status, :anchor_sha256, :created_at, :updated_at
        )
        ON CONFLICT(mission_id) DO UPDATE SET
            cid=excluded.cid,
            root_cid=excluded.root_cid,
            repo_id=excluded.repo_id,
            repo_root=excluded.repo_root,
            original_goal=excluded.original_goal,
            acceptance_criteria_json=excluded.acceptance_criteria_json,
            non_negotiables_json=excluded.non_negotiables_json,
            completed_milestones_json=excluded.completed_milestones_json,
            active_risks_json=excluded.active_risks_json,
            revisions_json=excluded.revisions_json,
            status=excluded.status,
            anchor_sha256=excluded.anchor_sha256,
            updated_at=excluded.updated_at
    """
    for db_p, full in ((ace_p, True), (st_p, False)):
        try:
            con = _open_uc_db(db_p, ensure_ace_full=full)
            try:
                ace_common.sqlite_write_immediate(con, db_p, lambda: con.execute(sql, mission))
            finally:
                con.close()
        except Exception:
            if full:
                raise


def set_mission(
    cid: str,
    repo_root: str,
    *,
    goal: str,
    acceptance_criteria: list[Any] | None = None,
    non_negotiables: list[str] | None = None,
    active_risks: list[str] | None = None,
    op: str = "set",
    mission_id: str = "",
    root_cid: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Create or revise a durable Mission Anchor across ace_state.db and hot state.db."""
    goal_clean = str(goal or "").strip()[:500]
    if not goal_clean:
        return {"ok": False, "error": "goal is required."}
    op_l = str(op or "set").strip().lower()
    if op_l not in ("set", "revise"):
        return {"ok": False, "error": f"Invalid mission op {op!r}; expected 'set' or 'revise'."}

    eff_cid = str(cid or "default").strip() or "default"
    rid, canon = ("", "")
    if repo_root and os.path.isdir(repo_root):
        rid, canon = ace_common.ace_repo_id(repo_root)
    now = int(time.time())
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)

    existing: dict[str, Any] | None = None
    if op_l == "revise" and ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            if mission_id:
                cur = con.execute("SELECT * FROM ultracode_missions WHERE mission_id = ?", (mission_id,))
            else:
                cur = con.execute(
                    "SELECT * FROM ultracode_missions WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
                    "AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
                    (eff_cid, rid),
                )
            existing = _row_to_dict(cur, cur.fetchone())
        except sqlite3.OperationalError:
            existing = None
        finally:
            con.close()

    if op_l == "revise" and existing is not None:
        revs = _json_loads_list(existing.get("revisions_json"))
        revs.append({"old_goal": str(existing.get("original_goal") or ""), "revised_at": now})
        revs = revs[-12:]
        mission = dict(existing)
        mission["original_goal"] = goal_clean
        if acceptance_criteria is not None:
            mission["acceptance_criteria_json"] = json.dumps(_normalize_criteria(acceptance_criteria), ensure_ascii=False)
        if non_negotiables is not None:
            nneg = [str(x).strip()[:160] for x in non_negotiables[:8] if str(x or "").strip()]
            mission["non_negotiables_json"] = json.dumps(nneg, ensure_ascii=False)
        if active_risks is not None:
            risks = [str(x).strip()[:160] for x in active_risks[:6] if str(x or "").strip()]
            mission["active_risks_json"] = json.dumps(risks, ensure_ascii=False)
        mission["revisions_json"] = json.dumps(revs, ensure_ascii=False)
        mission["updated_at"] = now
    else:
        mid = str(mission_id or "").strip() or f"msn_{uuid.uuid4().hex[:10]}"
        crit = _normalize_criteria(acceptance_criteria)
        nneg = [str(x).strip()[:160] for x in (non_negotiables or [])[:8] if str(x or "").strip()]
        risks = [str(x).strip()[:160] for x in (active_risks or [])[:6] if str(x or "").strip()]
        mission = {
            "mission_id": mid,
            "cid": eff_cid,
            "root_cid": str(root_cid or eff_cid),
            "repo_id": rid,
            "repo_root": canon or repo_root,
            "original_goal": goal_clean,
            "acceptance_criteria_json": json.dumps(crit, ensure_ascii=False),
            "non_negotiables_json": json.dumps(nneg, ensure_ascii=False),
            "completed_milestones_json": "[]",
            "active_risks_json": json.dumps(risks, ensure_ascii=False),
            "revisions_json": "[]",
            "status": "active",
            "anchor_sha256": "",
            "created_at": now,
            "updated_at": now,
        }

    mission["anchor_sha256"] = _compute_mission_sha(mission)
    _save_mission_dual(mission, state_db=st_p, ace_db=ace_p)

    # Link session to this mission
    sess, _ = _hydrate_or_load_ultracode_session(
        eff_cid, repo_root=canon or repo_root, root_cid=root_cid or eff_cid,
        state_db=st_p, ace_db=ace_p, create_if_missing=True,
    )
    if sess is not None:
        sess["mission_id"] = mission["mission_id"]
        if rid and not sess.get("repo_id"):
            sess["repo_id"] = rid
        if (canon or repo_root) and not sess.get("repo_root"):
            sess["repo_root"] = canon or repo_root
        _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)

    return {
        "ok": True,
        "mission_id": mission["mission_id"],
        "anchor_sha256": mission["anchor_sha256"],
        "mission": mission,
    }


def update_mission_progress(
    mission_id: str = "",
    *,
    cid: str = "",
    repo_root: str = "",
    criterion_id: str = "",
    verified: bool | None = None,
    verify_ref: str = "",
    milestone: str = "",
    checkpoint_id: str = "",
    add_risk: str = "",
    resolve_risk: str = "",
    status: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Update Mission Anchor criteria, milestones, risks, or lifecycle status atomically."""
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    rid = ""
    if repo_root and os.path.isdir(repo_root):
        rid, _ = ace_common.ace_repo_id(repo_root)

    mission: dict[str, Any] | None = None
    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            if mission_id:
                cur = con.execute("SELECT * FROM ultracode_missions WHERE mission_id = ?", (mission_id,))
            elif cid:
                cur = con.execute(
                    "SELECT * FROM ultracode_missions WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
                    "AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
                    (cid, rid),
                )
            elif rid:
                cur = con.execute(
                    "SELECT * FROM ultracode_missions WHERE repo_id = ? AND status = 'active' "
                    "ORDER BY updated_at DESC LIMIT 1",
                    (rid,),
                )
            else:
                cur = con.execute(
                    "SELECT * FROM ultracode_missions WHERE status = 'active' ORDER BY updated_at DESC LIMIT 1"
                )
            mission = _row_to_dict(cur, cur.fetchone())
        finally:
            con.close()

    if mission is None:
        return {"ok": False, "error": f"Active mission not found (mission_id={mission_id!r}, cid={cid!r})."}

    now = int(time.time())
    if criterion_id:
        crit = _json_loads_list(mission.get("acceptance_criteria_json"))
        matched = False
        for c in crit:
            if isinstance(c, dict) and str(c.get("id") or "").lower() == str(criterion_id).strip().lower():
                if verified is not None:
                    c["verified"] = bool(verified)
                if verify_ref:
                    c["verify_ref"] = str(verify_ref).strip()[:120]
                matched = True
                break
        if not matched:
            return {"ok": False, "error": f"Criterion {criterion_id!r} not found in mission {mission['mission_id']}."}
        mission["acceptance_criteria_json"] = json.dumps(crit, ensure_ascii=False)

    if milestone:
        ms = _json_loads_list(mission.get("completed_milestones_json"))
        entry: dict[str, Any] = {"text": str(milestone).strip()[:180], "at": now}
        if checkpoint_id:
            entry["checkpoint_id"] = str(checkpoint_id).strip()[:32]
        ms.append(entry)
        mission["completed_milestones_json"] = json.dumps(ms[-12:], ensure_ascii=False)

    if add_risk:
        risks = _json_loads_list(mission.get("active_risks_json"))
        r_clean = str(add_risk).strip()[:160]
        if r_clean and r_clean not in risks:
            risks.append(r_clean)
        mission["active_risks_json"] = json.dumps(risks[-6:], ensure_ascii=False)

    if resolve_risk:
        risks = _json_loads_list(mission.get("active_risks_json"))
        needle = str(resolve_risk).strip().lower()
        risks = [r for r in risks if needle not in str(r).lower()]
        mission["active_risks_json"] = json.dumps(risks, ensure_ascii=False)

    if status:
        st_l = str(status).strip().lower()
        if st_l not in ("active", "completed", "abandoned"):
            return {"ok": False, "error": f"Invalid mission status {status!r}."}
        mission["status"] = st_l

    mission["updated_at"] = now
    mission["anchor_sha256"] = _compute_mission_sha(mission)
    _save_mission_dual(mission, state_db=st_p, ace_db=ace_p)
    return {
        "ok": True,
        "mission_id": mission["mission_id"],
        "status": mission["status"],
        "anchor_sha256": mission["anchor_sha256"],
        "mission": mission,
    }


# ---------------------------------------------------------------------------
# Frozen API #7, #8, #9, #10 + replan_workstream + merge_wave
# ---------------------------------------------------------------------------

def _save_workstream_dual(
    ws: dict[str, Any],
    *,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> None:
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    sql = """
        INSERT INTO ultracode_workstreams(
            workstream_id, mission_id, cid, root_cid, repo_id, repo_root, name, wave,
            depends_on_json, owner_cid, mode, write_globs_json, read_globs_json, branch_id,
            model_tier, status, goal, brief_text, blocker_reason, created_at, updated_at
        ) VALUES (
            :workstream_id, :mission_id, :cid, :root_cid, :repo_id, :repo_root, :name, :wave,
            :depends_on_json, :owner_cid, :mode, :write_globs_json, :read_globs_json, :branch_id,
            :model_tier, :status, :goal, :brief_text, :blocker_reason, :created_at, :updated_at
        )
        ON CONFLICT(workstream_id) DO UPDATE SET
            mission_id=excluded.mission_id,
            cid=excluded.cid,
            root_cid=excluded.root_cid,
            repo_id=excluded.repo_id,
            repo_root=excluded.repo_root,
            name=excluded.name,
            wave=excluded.wave,
            depends_on_json=excluded.depends_on_json,
            owner_cid=excluded.owner_cid,
            mode=excluded.mode,
            write_globs_json=excluded.write_globs_json,
            read_globs_json=excluded.read_globs_json,
            branch_id=excluded.branch_id,
            model_tier=excluded.model_tier,
            status=excluded.status,
            goal=excluded.goal,
            brief_text=excluded.brief_text,
            blocker_reason=excluded.blocker_reason,
            updated_at=excluded.updated_at
    """
    for db_p, full in ((ace_p, True), (st_p, False)):
        try:
            con = _open_uc_db(db_p, ensure_ace_full=full)
            try:
                ace_common.sqlite_write_immediate(con, db_p, lambda: con.execute(sql, ws))
            finally:
                con.close()
        except Exception:
            if full:
                raise


def _assign_model_tier(mode: str, name: str, goal: str, requested: str = "") -> str:
    """Zero-Downgrade Guarantee: inherit for all writers, verifiers, architects, debuggers, critics."""
    if mode in ("read_write", "verifier"):
        return "inherit"
    combined = f"{name} {goal}".lower()
    if any(h in combined for h in _DEEP_ROLE_HINTS):
        return "inherit"
    req_l = str(requested or "").strip().lower()
    if req_l == "inherit":
        return "inherit"
    return "flash"


def _build_workstream_brief(
    ws: dict[str, Any],
    write_globs: list[str],
    read_globs: list[str],
    deps: list[str],
    mission_goal: str = "",
) -> str:
    lines = [
        f"[Workstream {ws['workstream_id']} | name={ws['name']} | wave={ws['wave']} | mode={ws['mode']} | model={ws['model_tier']}]",
        f"Goal: {ws['goal']}",
    ]
    if mission_goal:
        lines.append(f"Mission: {mission_goal[:220]}")
    if deps:
        lines.append("Depends on: " + ", ".join(deps))
    if write_globs:
        lines.append("Exclusive write_globs: " + ", ".join(write_globs))
    else:
        lines.append("Write scope: READ-ONLY (0 file edits permitted)")
    if read_globs:
        lines.append("Read focus: " + ", ".join(read_globs))
    lines.append(
        "Rules: Stay strictly inside write_globs (SEC-12C enforced). On out-of-scope file discovery, "
        "call mcp_ace_ultracode(action='replan') instead of editing outside ownership."
    )
    return _clamp_text("\n".join(lines), _MAX_BRIEF_BYTES)


def _check_warm_graph_coupling(
    canon_root: str,
    same_wave_ws: list[dict[str, Any]],
    matched_files_by_name: dict[str, set[str]],
) -> list[dict[str, Any]]:
    warnings: list[dict[str, Any]] = []
    if not canon_root or not os.path.isdir(canon_root) or len(same_wave_ws) < 2:
        return warnings
    try:
        import ace_graph
        eng = ace_graph._get_engine()
        _rid, g_root, db_p = eng.db_path_for(canon_root)
        if not db_p.is_file():
            return warnings
        with eng._ro_session(g_root, db_p) as con:
            file_id_by_rel: dict[str, int] = {}
            rel_by_fid: dict[int, str] = {}
            for fid, rel in con.execute("SELECT id, rel_path FROM files").fetchall():
                rl = str(rel or "").replace("\\", "/").lower()
                file_id_by_rel[rl] = int(fid)
                rel_by_fid[int(fid)] = str(rel or "")
            if not file_id_by_rel:
                return warnings
            node_fid: dict[int, int] = {
                int(nid): int(fid)
                for nid, fid in con.execute("SELECT id, file_id FROM nodes").fetchall()
            }
            edge_pairs: set[tuple[int, int]] = set()
            for src_n, dst_n, ek in con.execute(
                "SELECT src_node_id, dst_node_id, kind FROM edges "
                "WHERE kind IN ('CALLS','IMPORTS','INHERITS','IMPLEMENTS','WRITES_FIELD','READS_FIELD') LIMIT 20000"
            ).fetchall():
                sf = node_fid.get(int(src_n))
                df = node_fid.get(int(dst_n))
                if sf is not None and df is not None and sf != df:
                    edge_pairs.add((sf, df))

            for i in range(len(same_wave_ws)):
                for j in range(i + 1, len(same_wave_ws)):
                    wa = same_wave_ws[i]
                    wb = same_wave_ws[j]
                    fa_ids = {file_id_by_rel[f.lower()] for f in matched_files_by_name.get(wa["name"], set()) if f.lower() in file_id_by_rel}
                    fb_ids = {file_id_by_rel[f.lower()] for f in matched_files_by_name.get(wb["name"], set()) if f.lower() in file_id_by_rel}
                    if not fa_ids or not fb_ids:
                        continue
                    cross: list[str] = []
                    for sf in fa_ids:
                        for df in fb_ids:
                            if (sf, df) in edge_pairs:
                                cross.append(f"{rel_by_fid[sf]}->{rel_by_fid[df]}")
                            if (df, sf) in edge_pairs:
                                cross.append(f"{rel_by_fid[df]}->{rel_by_fid[sf]}")
                            if len(cross) >= 5:
                                break
                        if len(cross) >= 5:
                            break
                    if cross:
                        warnings.append({
                            "code": "CONTRACT_COUPLING_WARNING",
                            "wave": wa["wave"],
                            "workstreams": [wa["name"], wb["name"]],
                            "edges": cross[:5],
                            "message": f"Same-wave workstreams {wa['name']!r} and {wb['name']!r} share cross-file graph edges; freeze interface contract before parallel edits.",
                        })
    except Exception:
        pass
    return warnings


def plan_workstreams(
    repo_root: str,
    workstreams: list[dict[str, Any]],
    *,
    cid: str = "",
    root_cid: str = "",
    mission_id: str = "",
    repo_files: list[str] | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """4-stage pre-flight workstream planner: path safety -> Kahn DAG -> dual overlap -> warm graph coupling."""
    if not isinstance(workstreams, list) or not workstreams:
        return {"ok": False, "code": "INVALID_WORKSTREAM", "error": "workstreams must be a non-empty list."}

    rid, canon = ("", "")
    if repo_root and os.path.isdir(repo_root):
        rid, canon = ace_common.ace_repo_id(repo_root)
    else:
        canon = str(repo_root or "").strip()

    # Stage 1: Normalize & Path Safety
    parsed: list[dict[str, Any]] = []
    by_name: dict[str, dict[str, Any]] = {}
    for idx, raw in enumerate(workstreams):
        if not isinstance(raw, dict):
            return {"ok": False, "code": "INVALID_WORKSTREAM", "error": f"workstream[{idx}] must be an object."}
        name = str(raw.get("name") or f"ws_{idx + 1}").strip()
        if not name:
            return {"ok": False, "code": "INVALID_WORKSTREAM", "error": f"workstream[{idx}] has empty name."}
        if name in by_name:
            return {"ok": False, "code": "DUPLICATE_WORKSTREAM", "error": f"Duplicate workstream name: {name!r}"}

        mode = str(raw.get("mode") or "read_write").strip().lower()
        if mode not in ("read_write", "read_only", "verifier"):
            return {"ok": False, "code": "INVALID_WORKSTREAM", "error": f"Invalid mode {mode!r} for {name!r}."}

        raw_wg = raw.get("write_globs")
        wg_list = list(raw_wg) if isinstance(raw_wg, list) else []
        raw_rg = raw.get("read_globs")
        rg_list = list(raw_rg) if isinstance(raw_rg, list) else []

        if mode in ("read_only", "verifier") and wg_list:
            return {
                "ok": False,
                "code": "INVALID_WORKSTREAM",
                "error": f"{mode} workstream {name!r} must have empty write_globs.",
            }
        if mode == "read_write" and not wg_list:
            return {
                "ok": False,
                "code": "INVALID_WORKSTREAM",
                "error": f"read_write workstream {name!r} must specify non-empty write_globs.",
            }

        clean_wg: list[str] = []
        for g in wg_list:
            ok_g, norm_g, err_g = _validate_workstream_glob(str(g))
            if not ok_g:
                return {
                    "ok": False,
                    "code": "UNSAFE_GLOB",
                    "error": f"Unsafe write_glob {g!r} in {name!r}: {err_g}",
                }
            if norm_g not in clean_wg:
                clean_wg.append(norm_g)

        clean_rg: list[str] = []
        for g in rg_list:
            ok_g, norm_g, err_g = _validate_workstream_glob(str(g))
            if not ok_g:
                return {
                    "ok": False,
                    "code": "UNSAFE_GLOB",
                    "error": f"Unsafe read_glob {g!r} in {name!r}: {err_g}",
                }
            if norm_g not in clean_rg:
                clean_rg.append(norm_g)

        raw_deps = raw.get("depends_on")
        deps = [str(d).strip() for d in (raw_deps if isinstance(raw_deps, list) else []) if str(d or "").strip()]
        goal = str(raw.get("goal") or "").strip()[:300]
        ws_id = str(raw.get("workstream_id") or "").strip() or f"ws_{uuid.uuid4().hex[:8]}"
        entry = {
            "workstream_id": ws_id,
            "name": name,
            "mode": mode,
            "write_globs": clean_wg,
            "read_globs": clean_rg,
            "depends_on": deps,
            "goal": goal,
            "model_tier": _assign_model_tier(mode, name, goal, str(raw.get("model_tier") or "")),
            "wave": 1,
        }
        parsed.append(entry)
        by_name[name] = entry

    # Stage 2: Kahn's Topological Sort (O(V + E))
    in_deg: dict[str, int] = {w["name"]: 0 for w in parsed}
    adj: dict[str, list[str]] = {w["name"]: [] for w in parsed}
    for w in parsed:
        for dep in w["depends_on"]:
            if dep == w["name"]:
                return {
                    "ok": False,
                    "code": "CONFLICT_CYCLE",
                    "error": f"Workstream {w['name']!r} cannot depend on itself.",
                }
            if dep not in by_name:
                return {
                    "ok": False,
                    "code": "CONFLICT_UNKNOWN_DEP",
                    "error": f"Workstream {w['name']!r} depends on unknown workstream {dep!r}.",
                }
            adj[dep].append(w["name"])
            in_deg[w["name"]] += 1

    queue = [w["name"] for w in parsed if in_deg[w["name"]] == 0]
    topo_order: list[str] = []
    head_idx = 0
    while head_idx < len(queue):
        cur = queue[head_idx]
        head_idx += 1
        topo_order.append(cur)
        cur_wave = by_name[cur]["wave"]
        for nxt in adj[cur]:
            by_name[nxt]["wave"] = max(by_name[nxt]["wave"], cur_wave + 1)
            in_deg[nxt] -= 1
            if in_deg[nxt] == 0:
                queue.append(nxt)

    if len(topo_order) != len(parsed):
        cycle_nodes = [w["name"] for w in parsed if in_deg[w["name"]] > 0]
        return {
            "ok": False,
            "code": "CONFLICT_CYCLE",
            "cycle": cycle_nodes,
            "error": f"Dependency cycle detected among workstreams: {', '.join(cycle_nodes)}",
        }

    # Stage 3: Dual Extensional + Intensional Symbolic Glob Overlap Check per Wave
    if repo_files is not None:
        all_rel_files = [_norm_rel_posix(f, canon) for f in repo_files if str(f or "").strip()]
    elif canon and os.path.isdir(canon):
        try:
            _, walked = ace_common.get_fast_repo_fingerprint(canon)
            all_rel_files = [rel for rel, _mt, _sz in walked]
        except Exception:
            all_rel_files = []
    else:
        all_rel_files = []

    matched_files_by_name: dict[str, set[str]] = {}
    for w in parsed:
        if w["mode"] == "read_write":
            mset = {
                rf for rf in all_rel_files
                if any(_glob_match_ci(g, rf) for g in w["write_globs"])
            }
            matched_files_by_name[w["name"]] = mset

    by_wave_rw: dict[int, list[dict[str, Any]]] = {}
    for w in parsed:
        if w["mode"] == "read_write":
            by_wave_rw.setdefault(w["wave"], []).append(w)

    conflicts: list[dict[str, Any]] = []
    for wave_no, wlist in sorted(by_wave_rw.items()):
        for i in range(len(wlist)):
            for j in range(i + 1, len(wlist)):
                wa = wlist[i]
                wb = wlist[j]
                ext_overlap = sorted(matched_files_by_name[wa["name"]] & matched_files_by_name[wb["name"]])
                sym_pairs: list[list[str]] = []
                for ga in wa["write_globs"]:
                    for gb in wb["write_globs"]:
                        if _globs_may_overlap(ga, gb):
                            sym_pairs.append([ga, gb])
                if ext_overlap or sym_pairs:
                    conflicts.append({
                        "wave": wave_no,
                        "workstreams": [wa["name"], wb["name"]],
                        "extensional_files": ext_overlap[:10],
                        "symbolic_globs": sym_pairs[:10],
                    })

    if conflicts:
        return {
            "ok": False,
            "code": "CONFLICT_OVERLAP",
            "conflicts": conflicts,
            "error": (
                f"Same-wave write ownership overlap detected between "
                f"{conflicts[0]['workstreams'][0]!r} and {conflicts[0]['workstreams'][1]!r} "
                f"(wave {conflicts[0]['wave']}). Add a depends_on edge or make write_globs disjoint."
            ),
        }

    # Stage 4: Warm Graph Cross-File Coupling Warning (non-fatal)
    warnings: list[dict[str, Any]] = []
    for _wave_no, wlist in sorted(by_wave_rw.items()):
        warnings.extend(_check_warm_graph_coupling(canon, wlist, matched_files_by_name))

    # Resolve mission goal for briefs
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    mission_goal = ""
    if mission_id and ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            mrow = con.execute(
                "SELECT original_goal FROM ultracode_missions WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            if mrow:
                mission_goal = str(mrow[0] or "")
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    # Persist all planned workstreams dual-store
    now = int(time.time())
    eff_cid = str(cid or "default").strip() or "default"
    persisted: list[dict[str, Any]] = []
    for name in topo_order:
        w = by_name[name]
        row = {
            "workstream_id": w["workstream_id"],
            "mission_id": str(mission_id or ""),
            "cid": eff_cid,
            "root_cid": str(root_cid or eff_cid),
            "repo_id": rid,
            "repo_root": canon,
            "name": w["name"],
            "wave": int(w["wave"]),
            "depends_on_json": json.dumps(w["depends_on"], ensure_ascii=False),
            "owner_cid": "",
            "mode": w["mode"],
            "write_globs_json": json.dumps(w["write_globs"], ensure_ascii=False),
            "read_globs_json": json.dumps(w["read_globs"], ensure_ascii=False),
            "branch_id": "",
            "model_tier": w["model_tier"],
            "status": "planned",
            "goal": w["goal"],
            "brief_text": "",
            "blocker_reason": "",
            "created_at": now,
            "updated_at": now,
        }
        row["brief_text"] = _build_workstream_brief(row, w["write_globs"], w["read_globs"], w["depends_on"], mission_goal)
        _save_workstream_dual(row, state_db=st_p, ace_db=ace_p)
        persisted.append(row)

    waves_summary: dict[int, list[str]] = {}
    for row in persisted:
        waves_summary.setdefault(int(row["wave"]), []).append(row["name"])

    return {
        "ok": True,
        "repo_id": rid,
        "waves": waves_summary,
        "workstreams": persisted,
        "warnings": warnings,
    }


def _load_workstream(
    workstream_id: str,
    *,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> dict[str, Any] | None:
    if not workstream_id:
        return None
    for db_p in (_resolve_ace_db_path(ace_db), _resolve_state_db_path(state_db)):
        if not db_p.is_file():
            continue
        con = _open_uc_db(db_p, ensure_ace_full=False)
        try:
            cur = con.execute("SELECT * FROM ultracode_workstreams WHERE workstream_id = ?", (workstream_id,))
            row = _row_to_dict(cur, cur.fetchone())
            if row is not None:
                return row
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()
    return None


def claim_workstream(
    workstream_id: str,
    owner_cid: str,
    *,
    branch_id: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Atomically claim a planned workstream (planned -> running), activating SEC-12C locks."""
    if not workstream_id or not owner_cid:
        return {"ok": False, "error": "workstream_id and owner_cid are required."}
    ws = _load_workstream(workstream_id, state_db=state_db, ace_db=ace_db)
    if ws is None:
        return {"ok": False, "error": f"Workstream not found: {workstream_id}"}
    cur_status = str(ws.get("status") or "")
    cur_owner = str(ws.get("owner_cid") or "")
    if cur_status == "running" and cur_owner and cur_owner != owner_cid:
        return {
            "ok": False,
            "error": f"Workstream {workstream_id} is already running under owner {cur_owner}.",
        }
    if cur_status not in ("planned", "running", "blocked"):
        return {
            "ok": False,
            "error": f"Workstream {workstream_id} cannot be claimed from status {cur_status!r}.",
        }

    ws["status"] = "running"
    ws["owner_cid"] = str(owner_cid).strip()
    if branch_id:
        ws["branch_id"] = str(branch_id).strip()
    ws["updated_at"] = int(time.time())
    _save_workstream_dual(ws, state_db=state_db, ace_db=ace_db)
    return {"ok": True, "workstream_id": workstream_id, "owner_cid": ws["owner_cid"], "status": "running", "workstream": ws}


def release_workstream(
    workstream_id: str,
    *,
    status: str = "completed",
    blocker_reason: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Transition workstream to completed|merged|blocked|abandoned, releasing active write locks."""
    st_l = str(status or "completed").strip().lower()
    if st_l not in ("completed", "merged", "blocked", "abandoned"):
        return {"ok": False, "error": f"Invalid release status {status!r}."}
    ws = _load_workstream(workstream_id, state_db=state_db, ace_db=ace_db)
    if ws is None:
        return {"ok": False, "error": f"Workstream not found: {workstream_id}"}
    ws["status"] = st_l
    if blocker_reason:
        ws["blocker_reason"] = str(blocker_reason).strip()[:300]
    ws["updated_at"] = int(time.time())
    _save_workstream_dual(ws, state_db=state_db, ace_db=ace_db)
    return {"ok": True, "workstream_id": workstream_id, "status": st_l, "workstream": ws}


def check_workstream_write_lock(
    repo_root_or_id: str,
    target_rel_path: str,
    caller_cid: str,
    *,
    state_db: str | None = None,
    ace_db: str | None = None,
    config_path: str | None = None,
) -> dict[str, Any]:
    """Runtime SEC-12C file-ownership collision check against active running read_write workstreams."""
    uc_cfg = ace_common.load_ultracode_config(config_path)
    if not uc_cfg["enabled"] or not uc_cfg["workstream_lock_enforcement"]:
        return {"locked": False}

    raw_target = _strip_win_ext_prefix(target_rel_path)
    if not raw_target:
        return {"locked": False}

    explicit_repo_id = ""
    eff_base = ""
    raw_repo = _strip_win_ext_prefix(repo_root_or_id)
    if raw_repo:
        if re.fullmatch(r"[0-9a-fA-F]{16}", raw_repo) and not os.path.isdir(raw_repo):
            explicit_repo_id = raw_repo.lower()
        else:
            eff_base = raw_repo

    # Resolve canonical absolute path FIRST whenever possible (collapses '.'/'..' and handles subdir cwd!)
    abs_target = ""
    if os.path.isabs(raw_target):
        abs_target = os.path.abspath(raw_target)
    elif eff_base:
        abs_target = os.path.abspath(os.path.join(eff_base, raw_target))
    rel_fallback = _norm_rel_posix(raw_target, eff_base)

    caller = str(caller_cid or "").strip()
    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)

    db_candidates = [p for p in (st_p, ace_p) if p.is_file()]
    if not db_candidates:
        return {"locked": False}

    rows: list[tuple[Any, ...]] = []
    seen_ws: set[str] = set()
    for db_p in db_candidates:
        con = _open_uc_db(db_p, ensure_ace_full=False)
        try:
            if explicit_repo_id:
                fetched = con.execute(
                    "SELECT workstream_id, name, wave, owner_cid, write_globs_json, repo_root, repo_id "
                    "FROM ultracode_workstreams "
                    "WHERE status = 'running' AND mode = 'read_write' AND owner_cid != '' "
                    "AND owner_cid != ? AND repo_id = ?",
                    (caller, explicit_repo_id),
                ).fetchall()
            else:
                fetched = con.execute(
                    "SELECT workstream_id, name, wave, owner_cid, write_globs_json, repo_root, repo_id "
                    "FROM ultracode_workstreams "
                    "WHERE status = 'running' AND mode = 'read_write' AND owner_cid != '' "
                    "AND owner_cid != ?",
                    (caller,),
                ).fetchall()
            for r in fetched:
                wid_k = str(r[0])
                if wid_k not in seen_ws:
                    seen_ws.add(wid_k)
                    rows.append(r)
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    for ws_id, name, wave, owner_cid, wg_json, ws_repo_root, ws_repo_id in rows:
        ws_root_s = str(ws_repo_root or "").strip()
        if abs_target and ws_root_s:
            contained, eff_rel = _is_path_under_root(abs_target, ws_root_s)
            if not contained:
                # Strict repo_root containment: zero cross-repo false-denies!
                continue
        else:
            if explicit_repo_id and ws_repo_id and str(ws_repo_id).lower() != explicit_repo_id:
                continue
            eff_rel = rel_fallback
        if not eff_rel:
            continue
        globs = _json_loads_list(wg_json)
        for pat in globs:
            if _glob_match_ci(str(pat), eff_rel):
                owner_s = str(owner_cid)
                return {
                    "locked": True,
                    "decision": "deny",
                    "workstream_id": str(ws_id),
                    "workstream_name": str(name),
                    "wave": int(wave),
                    "owner_cid": owner_s,
                    "reason": (
                        f"SEC-12C: File ownership lock held by active workstream {ws_id} "
                        f"({name}, wave={wave}, owner={owner_s[:12]}). "
                        "Coordinate via mcp_ace_ultracode(action='replan') or wait for wave merge."
                    ),
                }
    return {"locked": False}


def replan_workstream(
    workstream_id: str,
    *,
    reason: str,
    discovered_files: list[str] | None = None,
    new_risk: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Expand disjoint write_globs atomically or block + schedule Wave W+1 follow-up on collision."""
    ws = _load_workstream(workstream_id, state_db=state_db, ace_db=ace_db)
    if ws is None:
        return {"ok": False, "error": f"Workstream not found: {workstream_id}"}

    clean_disc: list[str] = []
    for raw_f in (discovered_files or []):
        ok_g, norm_g, err_g = _validate_workstream_glob(str(raw_f))
        if not ok_g:
            return {"ok": False, "code": "UNSAFE_GLOB", "error": f"Unsafe discovered_file {raw_f!r}: {err_g}"}
        if norm_g not in clean_disc:
            clean_disc.append(norm_g)

    if new_risk and ws.get("mission_id"):
        update_mission_progress(
            str(ws["mission_id"]),
            add_risk=new_risk,
            state_db=state_db,
            ace_db=ace_db,
        )

    if not clean_disc:
        return {"ok": True, "outcome": "noted", "workstream_id": workstream_id, "reason": str(reason or "")}

    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    colliding: list[dict[str, Any]] = []
    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            sib_rows = con.execute(
                "SELECT workstream_id, name, write_globs_json FROM ultracode_workstreams "
                "WHERE repo_id = ? AND wave = ? AND mode = 'read_write' "
                "AND status IN ('planned','running') AND workstream_id != ?",
                (ws["repo_id"], int(ws["wave"]), workstream_id),
            ).fetchall()
            for s_id, s_name, s_wg in sib_rows:
                s_globs = _json_loads_list(s_wg)
                for df in clean_disc:
                    if any(_globs_may_overlap(df, str(sg)) for sg in s_globs):
                        colliding.append({"workstream_id": str(s_id), "name": str(s_name), "file": df})
                        break
        finally:
            con.close()

    now = int(time.time())
    if not colliding:
        cur_globs = [str(g) for g in _json_loads_list(ws.get("write_globs_json"))]
        for df in clean_disc:
            if df not in cur_globs:
                cur_globs.append(df)
        ws["write_globs_json"] = json.dumps(cur_globs, ensure_ascii=False)
        ws["brief_text"] = _build_workstream_brief(
            ws,
            cur_globs,
            [str(g) for g in _json_loads_list(ws.get("read_globs_json"))],
            [str(d) for d in _json_loads_list(ws.get("depends_on_json"))],
        )
        ws["updated_at"] = now
        _save_workstream_dual(ws, state_db=st_p, ace_db=ace_p)
        return {
            "ok": True,
            "outcome": "expanded",
            "workstream_id": workstream_id,
            "write_globs": cur_globs,
        }

    # Collision -> block current workstream and schedule Wave W+1 follow-up
    ws["status"] = "blocked"
    ws["blocker_reason"] = str(reason or "write_glob_collision")[:300]
    ws["updated_at"] = now
    _save_workstream_dual(ws, state_db=st_p, ace_db=ace_p)

    next_wave = int(ws["wave"]) + 1
    dep_names = [ws["name"]] + [c["name"] for c in colliding]
    followup_id = f"ws_{uuid.uuid4().hex[:8]}"
    followup = {
        "workstream_id": followup_id,
        "mission_id": str(ws.get("mission_id") or ""),
        "cid": str(ws.get("cid") or "default"),
        "root_cid": str(ws.get("root_cid") or ws.get("cid") or "default"),
        "repo_id": str(ws.get("repo_id") or ""),
        "repo_root": str(ws.get("repo_root") or ""),
        "name": f"{ws['name']}_followup_w{next_wave}",
        "wave": next_wave,
        "depends_on_json": json.dumps(dep_names, ensure_ascii=False),
        "owner_cid": "",
        "mode": "read_write",
        "write_globs_json": json.dumps(clean_disc, ensure_ascii=False),
        "read_globs_json": str(ws.get("read_globs_json") or "[]"),
        "branch_id": "",
        "model_tier": "inherit",
        "status": "planned",
        "goal": f"Follow-up for {ws['name']}: {str(reason or '')[:200]}",
        "brief_text": "",
        "blocker_reason": "",
        "created_at": now,
        "updated_at": now,
    }
    followup["brief_text"] = _build_workstream_brief(
        followup, clean_disc, _json_loads_list(followup["read_globs_json"]), dep_names
    )
    _save_workstream_dual(followup, state_db=st_p, ace_db=ace_p)
    return {
        "ok": True,
        "outcome": "deferred_next_wave",
        "blocked_workstream_id": workstream_id,
        "followup_workstream_id": followup_id,
        "followup_wave": next_wave,
        "colliding_workstreams": colliding,
    }


def merge_wave(
    repo_root: str,
    wave: int,
    *,
    mission_id: str = "",
    cid: str = "",
    dry_run: bool = False,
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Run ace_branch Gate 1.5 dry-run pre-flight across wave branches, Admin Tier A checkpoint, then 3-way CoW merge."""
    if not repo_root or not os.path.isdir(repo_root):
        return {"ok": False, "error": f"repo_root does not exist or is not a directory: {repo_root}"}

    repo_id, canon_root = ace_common.ace_repo_id(repo_root)
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    wave_i = max(1, int(wave or 1))

    wave_rows: list[dict[str, Any]] = []
    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            if mission_id:
                cur = con.execute(
                    "SELECT * FROM ultracode_workstreams WHERE repo_id = ? AND wave = ? AND mission_id = ? "
                    "AND mode = 'read_write' AND status NOT IN ('merged','abandoned') "
                    "ORDER BY created_at ASC, workstream_id ASC",
                    (repo_id, wave_i, mission_id),
                )
            else:
                cur = con.execute(
                    "SELECT * FROM ultracode_workstreams WHERE repo_id = ? AND wave = ? "
                    "AND mode = 'read_write' AND status NOT IN ('merged','abandoned') "
                    "ORDER BY created_at ASC, workstream_id ASC",
                    (repo_id, wave_i),
                )
            for row in cur.fetchall():
                d = _row_to_dict(cur, row)
                if d:
                    wave_rows.append(d)
        finally:
            con.close()

    if not wave_rows:
        return {
            "ok": True,
            "wave": wave_i,
            "dry_run": bool(dry_run),
            "merged_workstreams": [],
            "preflight": [],
            "message": f"No unmerged read_write workstreams found in wave {wave_i}.",
        }

    import ace_branch

    preflight: list[dict[str, Any]] = []
    branched_rows = [w for w in wave_rows if str(w.get("branch_id") or "").strip()]
    for w in branched_rows:
        bid = str(w["branch_id"]).strip()
        pf = ace_branch.verify_and_maybe_merge(
            bid,
            auto_merge=True,
            dry_run=True,
            cid=cid,
        )
        preflight.append({
            "workstream_id": w["workstream_id"],
            "name": w["name"],
            "branch_id": bid,
            "ok": bool(pf.get("ok")),
            "error": str(pf.get("error") or ""),
        })
        if not pf.get("ok"):
            return {
                "ok": False,
                "wave": wave_i,
                "dry_run": bool(dry_run),
                "failed_workstream_id": w["workstream_id"],
                "branch_id": bid,
                "preflight": preflight,
                "error": f"Wave {wave_i} pre-flight failed on {w['name']} ({bid}): {pf.get('error')}",
            }

    if dry_run:
        return {
            "ok": True,
            "wave": wave_i,
            "dry_run": True,
            "preflight": preflight,
            "merged_workstreams": [],
        }

    # Admin pre-merge Tier A checkpoint if Admin Mode is active
    admin_chk_id = ""
    try:
        if ace_common.get_autonomy_mode(config_path) == "admin":
            import ace_admin
            chk_res = ace_admin.create_checkpoint(
                canon_root,
                cid=cid,
                label=f"pre_wave_{wave_i}_merge",
                trigger_reason="pre_branch_merge",
                kind="sha256_snapshot",
                config_path=config_path,
                state_db=str(st_p) if state_db else None,
                ace_db=str(ace_p) if ace_db else None,
            )
            if chk_res.get("ok"):
                admin_chk_id = str(chk_res.get("checkpoint_id") or "")
    except Exception:
        admin_chk_id = ""

    merge_results: list[dict[str, Any]] = []
    merged_ws: list[str] = []
    for w in wave_rows:
        bid = str(w.get("branch_id") or "").strip()
        if bid:
            mres = ace_branch.merge_branch(
                bid,
                dry_run=False,
                conflict_mode="fail",
                cid=cid,
                skip_admin_checkpoint=bool(admin_chk_id),
            )
            merge_results.append({
                "workstream_id": w["workstream_id"],
                "branch_id": bid,
                "ok": bool(mres.get("ok")),
                "merged_files": mres.get("merged_files", []),
                "error": str(mres.get("error") or ""),
            })
            if not mres.get("ok"):
                return {
                    "ok": False,
                    "wave": wave_i,
                    "dry_run": False,
                    "admin_checkpoint_id": admin_chk_id,
                    "failed_workstream_id": w["workstream_id"],
                    "branch_id": bid,
                    "merged_workstreams": merged_ws,
                    "merge_results": merge_results,
                    "error": f"Wave {wave_i} merge failed on {w['name']} ({bid}): {mres.get('error')}",
                }
        w["status"] = "merged"
        w["updated_at"] = int(time.time())
        _save_workstream_dual(w, state_db=st_p, ace_db=ace_p)
        merged_ws.append(w["workstream_id"])

    return {
        "ok": True,
        "wave": wave_i,
        "dry_run": False,
        "admin_checkpoint_id": admin_chk_id,
        "preflight": preflight,
        "merged_workstreams": merged_ws,
        "merge_results": merge_results,
    }


# ---------------------------------------------------------------------------
# Frozen API #11, #12, #13, #14: Hypothesis Ledger, Review & Anti-Thrash
# ---------------------------------------------------------------------------

def _save_hypothesis_dual(
    hyp: dict[str, Any],
    *,
    state_db: str | Path | None = None,
    ace_db: str | Path | None = None,
) -> None:
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    sql = """
        INSERT INTO ultracode_hypotheses(
            hyp_id, mission_id, cid, repo_id, statement, prediction, status,
            evidence_json, attempt_count, created_at, updated_at
        ) VALUES (
            :hyp_id, :mission_id, :cid, :repo_id, :statement, :prediction, :status,
            :evidence_json, :attempt_count, :created_at, :updated_at
        )
        ON CONFLICT(hyp_id) DO UPDATE SET
            mission_id=excluded.mission_id,
            statement=excluded.statement,
            prediction=excluded.prediction,
            status=excluded.status,
            evidence_json=excluded.evidence_json,
            attempt_count=excluded.attempt_count,
            updated_at=excluded.updated_at
    """
    for db_p, full in ((ace_p, True), (st_p, False)):
        try:
            con = _open_uc_db(db_p, ensure_ace_full=full)
            try:
                ace_common.sqlite_write_immediate(con, db_p, lambda: con.execute(sql, hyp))
            finally:
                con.close()
        except Exception:
            if full:
                raise


def record_hypothesis(
    cid: str,
    repo_root: str,
    *,
    statement: str,
    prediction: str = "",
    mission_id: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Record a falsifiable root-cause hypothesis; clears pivot_required once >=2 active hypotheses exist."""
    stmt = _clamp_text(str(statement or "").strip(), 240)
    if not stmt:
        return {"ok": False, "error": "statement is required."}
    pred = _clamp_text(str(prediction or "").strip(), 240)
    eff_cid = str(cid or "default").strip() or "default"
    rid = ""
    if repo_root and os.path.isdir(repo_root):
        rid, _ = ace_common.ace_repo_id(repo_root)
    now = int(time.time())
    hyp = {
        "hyp_id": f"hyp_{uuid.uuid4().hex[:8]}",
        "mission_id": str(mission_id or ""),
        "cid": eff_cid,
        "repo_id": rid,
        "statement": stmt,
        "prediction": pred,
        "status": "active",
        "evidence_json": "[]",
        "attempt_count": 0,
        "created_at": now,
        "updated_at": now,
    }
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    _save_hypothesis_dual(hyp, state_db=st_p, ace_db=ace_p)

    # Clear pivot_required once >= 2 active competing hypotheses exist for this session
    pivot_cleared = False
    con = _open_uc_db(ace_p, ensure_ace_full=False)
    try:
        active_cnt = int(
            (
                con.execute(
                    "SELECT COUNT(*) FROM ultracode_hypotheses WHERE cid = ? AND status = 'active'",
                    (eff_cid,),
                ).fetchone()
                or (0,)
            )[0]
        )
    finally:
        con.close()

    if active_cnt >= 2:
        sess, _ = _hydrate_or_load_ultracode_session(
            eff_cid, repo_root=repo_root, state_db=st_p, ace_db=ace_p, create_if_missing=False
        )
        if sess is not None and int(sess.get("pivot_required") or 0) == 1:
            sess["pivot_required"] = 0
            sess["pivot_reason"] = ""
            _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
            pivot_cleared = True

    return {
        "ok": True,
        "hyp_id": hyp["hyp_id"],
        "active_hypotheses": active_cnt,
        "pivot_cleared": pivot_cleared,
        "hypothesis": hyp,
    }


def update_hypothesis(
    hyp_id: str,
    *,
    status: str = "",
    evidence: str = "",
    increment_attempts: bool = False,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Update hypothesis status (active|supported|refuted|superseded) and append concise evidence."""
    if not hyp_id:
        return {"ok": False, "error": "hyp_id is required."}
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)
    hyp: dict[str, Any] | None = None
    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            cur = con.execute("SELECT * FROM ultracode_hypotheses WHERE hyp_id = ?", (hyp_id,))
            hyp = _row_to_dict(cur, cur.fetchone())
        finally:
            con.close()
    if hyp is None:
        return {"ok": False, "error": f"Hypothesis not found: {hyp_id}"}

    if status:
        st_l = str(status).strip().lower()
        if st_l not in ("active", "supported", "refuted", "superseded"):
            return {"ok": False, "error": f"Invalid hypothesis status {status!r}."}
        hyp["status"] = st_l
    if evidence:
        ev = _json_loads_list(hyp.get("evidence_json"))
        ev.append({"text": _clamp_text(str(evidence).strip(), 240), "at": int(time.time())})
        hyp["evidence_json"] = json.dumps(ev[-12:], ensure_ascii=False)
    if increment_attempts:
        hyp["attempt_count"] = int(hyp.get("attempt_count") or 0) + 1
    hyp["updated_at"] = int(time.time())
    _save_hypothesis_dual(hyp, state_db=st_p, ace_db=ace_p)
    return {"ok": True, "hyp_id": hyp_id, "status": hyp["status"], "hypothesis": hyp}


def record_review(
    cid: str,
    repo_root: str,
    *,
    edited_files: list[str] | None = None,
    checks: dict[str, Any] | None = None,
    blind_spots: list[str] | None = None,
    verdict: str = "",
    mission_id: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Record a grounded Blind-Spot Review with automatic warm-graph caller, criteria & invariant cross-checks."""
    eff_cid = str(cid or "default").strip() or "default"
    rid, canon = ("", "")
    if repo_root and os.path.isdir(repo_root):
        rid, canon = ace_common.ace_repo_id(repo_root)
    ace_p = _resolve_ace_db_path(ace_db)
    st_p = _resolve_state_db_path(state_db)

    sess, _ = _hydrate_or_load_ultracode_session(
        eff_cid, repo_root=canon or repo_root, state_db=st_p, ace_db=ace_p, create_if_missing=False
    )
    eff_edited = [
        _norm_rel_posix(f, canon)
        for f in (edited_files if edited_files is not None else _json_loads_list(sess.get("edited_files_json") if sess else "[]"))
        if str(f or "").strip()
    ]
    edited_set_low = {f.lower() for f in eff_edited}
    auto_checks: dict[str, Any] = dict(checks) if isinstance(checks, dict) else {}
    auto_blind_spots: list[str] = [str(b).strip()[:200] for b in (blind_spots or []) if str(b or "").strip()]

    # 1. Warm AceGraphEngine caller cross-check (never cold-builds!)
    unchecked_callers: list[str] = []
    if canon and os.path.isdir(canon) and eff_edited:
        try:
            import ace_graph
            eng = ace_graph._get_engine()
            _, _, g_db = eng.db_path_for(canon)
            if g_db.is_file():
                for rel_f in eff_edited[:6]:
                    nds = eng.query_nodes(canon, target="", path_prefix=rel_f, limit=4)
                    for nd in nds:
                        sym = str(nd.get("qualname") or nd.get("name") or "")
                        if not sym:
                            continue
                        callers = eng.query_callers_if_warm(canon, sym, limit=4)
                        if not callers:
                            continue
                        for c_item in callers:
                            cf = str(c_item.get("file") or "").replace("\\", "/")
                            if cf and cf.lower() not in edited_set_low:
                                tag = f"{c_item.get('caller', '?')}@{cf}:{c_item.get('line', 0)}"
                                if tag not in unchecked_callers:
                                    unchecked_callers.append(tag)
                                if len(unchecked_callers) >= 8:
                                    break
                        if len(unchecked_callers) >= 8:
                            break
        except Exception:
            pass
    if unchecked_callers:
        auto_checks["UNCHECKED_CALLERS"] = unchecked_callers

    # 2. Active mission unchecked acceptance criteria + 3. active hypotheses + 4. anchored invariants
    unchecked_criteria: list[str] = []
    unresolved_hyps: list[str] = []
    anchored_invariants: list[str] = []
    eff_mission_id = str(mission_id or (sess.get("mission_id") if sess else "") or "")
    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=True)
        try:
            if eff_mission_id:
                mrow = con.execute(
                    "SELECT mission_id, acceptance_criteria_json FROM ultracode_missions WHERE mission_id = ?",
                    (eff_mission_id,),
                ).fetchone()
            else:
                mrow = con.execute(
                    "SELECT mission_id, acceptance_criteria_json FROM ultracode_missions "
                    "WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) AND status = 'active' "
                    "ORDER BY updated_at DESC LIMIT 1",
                    (eff_cid, rid),
                ).fetchone()
            if mrow:
                eff_mission_id = str(mrow[0])
                for c in _json_loads_list(mrow[1]):
                    if isinstance(c, dict) and not c.get("verified"):
                        unchecked_criteria.append(f"{c.get('id', '?')}:{str(c.get('text') or '')[:80]}")

            for hid, stmt, att in con.execute(
                "SELECT hyp_id, statement, attempt_count FROM ultracode_hypotheses "
                "WHERE cid = ? AND status = 'active' ORDER BY updated_at DESC LIMIT 5",
                (eff_cid,),
            ).fetchall():
                if int(att or 0) > 0 or (sess and int(sess.get("consecutive_errors") or 0) > 0):
                    unresolved_hyps.append(f"{hid}:{str(stmt)[:80]}")

            if rid:
                for k, val, rel_a in con.execute(
                    "SELECT rk.key, rk.value, rka.rel_path FROM repo_knowledge rk "
                    "JOIN repo_knowledge_anchors rka ON rka.entry_id = rk.id "
                    "WHERE rk.repo_id = ? LIMIT 20",
                    (rid,),
                ).fetchall():
                    if not edited_set_low or str(rel_a or "").replace("\\", "/").lower() in edited_set_low:
                        anchored_invariants.append(f"{k}:{str(val)[:80]}")
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    if unchecked_criteria:
        auto_checks["UNCHECKED_ACCEPTANCE_CRITERIA"] = unchecked_criteria
    if unresolved_hyps:
        auto_checks["UNRESOLVED_HYPOTHESES"] = unresolved_hyps
    if anchored_invariants:
        auto_checks["ANCHORED_INVARIANTS"] = anchored_invariants[:6]

    v_norm = str(verdict or "").strip().lower()
    if v_norm not in ("pass", "fix_required"):
        v_norm = "fix_required" if (auto_blind_spots or unchecked_criteria) else "pass"

    now = int(time.time())
    review = {
        "review_id": f"rev_{uuid.uuid4().hex[:8]}",
        "mission_id": eff_mission_id,
        "cid": eff_cid,
        "repo_id": rid,
        "edited_files_json": json.dumps(eff_edited[:64], ensure_ascii=False),
        "checks_json": json.dumps(auto_checks, ensure_ascii=False),
        "blind_spots_json": json.dumps(auto_blind_spots[:12], ensure_ascii=False),
        "verdict": v_norm,
        "created_at": now,
    }
    sql = """
        INSERT INTO ultracode_reviews(
            review_id, mission_id, cid, repo_id, edited_files_json,
            checks_json, blind_spots_json, verdict, created_at
        ) VALUES (
            :review_id, :mission_id, :cid, :repo_id, :edited_files_json,
            :checks_json, :blind_spots_json, :verdict, :created_at
        )
    """
    for db_p, full in ((ace_p, True), (st_p, False)):
        try:
            con = _open_uc_db(db_p, ensure_ace_full=full)
            try:
                ace_common.sqlite_write_immediate(con, db_p, lambda: con.execute(sql, review))
            finally:
                con.close()
        except Exception:
            if full:
                raise

    return {
        "ok": True,
        "review_id": review["review_id"],
        "verdict": v_norm,
        "checks": auto_checks,
        "blind_spots": auto_blind_spots,
        "review": review,
    }


def _format_pivot_banner(sess: dict[str, Any]) -> str:
    reason = str(sess.get("pivot_reason") or "THRASH_DETECTED")[:64]
    tier = str(sess.get("tier") or "T2")
    osc = int(sess.get("oscillation_count") or 0)
    errs = int(sess.get("consecutive_errors") or 0)
    txt = (
        f"[ULTRACODE PIVOT | trigger={reason} | tier={tier} | osc={osc} | errs={errs}]\n"
        "Stop patching the current theory. "
        "1) Refute failing hypothesis via mcp_ace_ultracode(action='hypothesis', op='refute'). "
        "2) Record >=2 distinct competing root-cause hypotheses with falsifiable predictions. "
        "3) Run mcp_ace_ultracode(action='context_pack') on impacted symbols before editing again."
    )
    return _clamp_text(txt, _MAX_PIVOT_BYTES)


def _compute_distinct_modules(edited_files: list[str], repo_root: str = "") -> int:
    mods: set[str] = set()
    for p in edited_files:
        rel = _norm_rel_posix(p, repo_root)
        if not rel:
            continue
        parts = [seg for seg in rel.split("/") if seg]
        if len(parts) >= 2:
            # Prefer immediate parent directory (or first segment for 2-part paths)
            mods.add("/".join(parts[:-1]).lower())
        else:
            mods.add("(root)")
    return len(mods)


def detect_thrash_or_oscillation(
    cid: str,
    *,
    event_type: str,
    norm_path: str = "",
    file_sha256_16: str = "",
    error_sig: str = "",
    reread_overlap: bool = False,
    verify_passed: bool = False,
    turn_step: int = 0,
    repo_root: str = "",
    config_path: str | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Zero-spawn edit oscillation (A->B->A + >=4 churn), repeat-error & reread thrash detector (§4.3)."""
    ev = str(event_type or "").strip().lower()
    if ev not in ("edit", "error", "reread", "verify_pass", "reset"):
        return {"ok": False, "error": f"Invalid event_type {event_type!r}."}

    uc_cfg = ace_common.load_ultracode_config(config_path)
    if ev != "reset" and (not uc_cfg["enabled"] or not uc_cfg["anti_thrash_enabled"]):
        return {
            "ok": True,
            "active": False,
            "pivot_required": False,
            "pivot_reason": "",
            "pivot_banner": "",
        }

    eff_cid = str(cid or "default").strip() or "default"
    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)
    sess, _ = _hydrate_or_load_ultracode_session(
        eff_cid, uc_cfg=uc_cfg, repo_root=repo_root, state_db=st_p, ace_db=ace_p, create_if_missing=True
    )
    assert sess is not None
    now = int(time.time())
    eff_root = str(repo_root or sess.get("repo_root") or "")

    triggered = False
    if ev == "edit":
        np_str = str(norm_path or "").strip()
        np_key = ace_common.norm_path_key(np_str) if np_str else ""
        path_h8 = hashlib.sha256(np_key.encode("utf-8", errors="replace")).hexdigest()[:8] if np_key else ""
        sha16 = str(file_sha256_16 or "").strip().lower()[:16]
        if not sha16 and np_str and os.path.isfile(np_str):
            try:
                if os.path.getsize(np_str) <= _MAX_HASH_FILE_BYTES:
                    sha16 = hashlib.sha256(Path(np_str).read_bytes()).hexdigest()[:16]
            except OSError:
                sha16 = ""

        hist = _json_loads_list(sess.get("edit_history_json"))
        same_file_shas = [
            str(entry[1])
            for entry in hist
            if isinstance(entry, list) and len(entry) >= 2 and str(entry[0]) == path_h8
        ]

        # (a) A -> B -> A state revisit
        osc_aba = False
        if path_h8 and sha16 and len(same_file_shas) >= 2:
            for prev_idx in range(len(same_file_shas) - 1):
                if same_file_shas[prev_idx] == sha16:
                    # Must have at least 1 different hash strictly in between
                    if any(s != sha16 for s in same_file_shas[prev_idx + 1:]):
                        osc_aba = True
                        break

        # (b) Hot-file churn (>= 4 edits to same path since last_verify_pass_at)
        churn = bool(path_h8 and (len(same_file_shas) + 1) >= 4)

        if path_h8:
            cap = max(6, min(24, int(uc_cfg.get("oscillation_window") or 6)))
            hist.append([path_h8, sha16, int(turn_step or 0)])
            hist = hist[-cap:]
            sess["edit_history_json"] = json.dumps(hist, ensure_ascii=False, separators=(",", ":"))

        raw_edited = [str(x) for x in _json_loads_list(sess.get("edited_files_json"))]
        edited_files: list[str] = []
        seen_ef: set[str] = set()
        for x in raw_edited:
            nx = _norm_rel_posix(x, eff_root).lower()
            if nx and nx not in seen_ef:
                seen_ef.add(nx)
                edited_files.append(nx)
        rel_disp = _norm_rel_posix(np_str, eff_root).lower() if np_str else ""
        if rel_disp and rel_disp not in seen_ef:
            seen_ef.add(rel_disp)
            edited_files.append(rel_disp)
        edited_files = edited_files[-128:]
        sess["edited_files_json"] = json.dumps(edited_files, ensure_ascii=False)
        sess["edited_files_count"] = len(edited_files)
        sess["distinct_modules_count"] = _compute_distinct_modules(edited_files, eff_root)
        sess["last_edit_at"] = now

        if osc_aba or churn:
            triggered = True
            bn = os.path.basename(np_str.rstrip("\\/")) or path_h8 or "file"
            sess["oscillation_count"] = int(sess.get("oscillation_count") or 0) + 1
            sess["pivot_required"] = 1
            sess["pivot_reason"] = f"THRASH_OSCILLATION({bn})"

    elif ev == "error":
        sig = str(error_sig or "").strip()[:16]
        prev_sig = str(sess.get("last_error_sig") or "")
        sess["consecutive_errors"] = int(sess.get("consecutive_errors") or 0) + 1
        sess["last_error_sig"] = sig
        if (sig and sig == prev_sig) or int(sess["consecutive_errors"]) >= 2:
            triggered = True
            sess["pivot_required"] = 1
            sess["pivot_reason"] = f"THRASH_REPEAT_ERR({(sig or 'err')[:8]})"

    elif ev == "reread":
        if reread_overlap:
            sess["reread_thrash_count"] = int(sess.get("reread_thrash_count") or 0) + 1

    elif ev == "verify_pass":
        if verify_passed or ev == "verify_pass":
            sess["consecutive_errors"] = 0
            sess["pivot_required"] = 0
            sess["pivot_reason"] = ""
            sess["edit_history_json"] = "[]"
            sess["last_verify_pass_at"] = now

    elif ev == "reset":
        sess["consecutive_errors"] = 0
        sess["last_error_sig"] = ""
        sess["oscillation_count"] = 0
        sess["reread_thrash_count"] = 0
        sess["pivot_required"] = 0
        sess["pivot_reason"] = ""
        sess["edit_history_json"] = "[]"

    _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
    pivot_req = bool(sess.get("pivot_required"))
    return {
        "ok": True,
        "active": True,
        "triggered": triggered,
        "pivot_required": pivot_req,
        "pivot_reason": str(sess.get("pivot_reason") or ""),
        "oscillation_count": int(sess.get("oscillation_count") or 0),
        "consecutive_errors": int(sess.get("consecutive_errors") or 0),
        "reread_thrash_count": int(sess.get("reread_thrash_count") or 0),
        "pivot_banner": _format_pivot_banner(sess) if pivot_req else "",
    }


# ---------------------------------------------------------------------------
# Frozen API #15, #16, #17: Hook Helpers (PreInvocation, Stop Audit, SEC-12)
# ---------------------------------------------------------------------------

def _is_non_root_payload(pl: dict[str, Any], cid: str) -> bool:
    root_cid = str(pl.get("rootConversationId") or pl.get("root_conversation_id") or "").strip()
    return bool(
        pl.get("is_swarm_worker")
        or pl.get("isSwarmWorker")
        or pl.get("is_subagent")
        or pl.get("isSubagent")
        or pl.get("req_is_child")
        or pl.get("caller_is_ro")
        or pl.get("callerIsRo")
        or (root_cid and cid and root_cid != cid)
    )


def format_ultracode_pre_invocation(
    cid: str,
    payload: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    admin_context: dict[str, Any] | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
) -> dict[str, Any]:
    """Delta-gated PreInvocation steering (0 B OFF/T0/unchanged; <=550 B UC; <=720 B Admin+UC; <=420 B pivot)."""
    uc_cfg = _extract_ultracode(cfg)
    pl = payload if isinstance(payload, dict) else {}
    eff_cid = str(cid or pl.get("conversationId") or pl.get("conversation_id") or "").strip()

    admin_active = bool(
        isinstance(admin_context, dict)
        and (admin_context.get("active") or admin_context.get("inject") or admin_context.get("phase"))
    )
    noop = {
        "inject": False,
        "text": "",
        "hash": "",
        "tier": "T0",
        "score": 0,
        "hydrated": False,
        "fused": False,
    }

    if not uc_cfg["enabled"]:
        if admin_active and admin_context and admin_context.get("inject") and admin_context.get("text"):
            return {
                "inject": True,
                "text": str(admin_context["text"]),
                "hash": str(admin_context.get("hash") or ""),
                "tier": "T0",
                "score": 0,
                "hydrated": bool(admin_context.get("hydrated", False)),
                "fused": False,
            }
        return noop

    if not eff_cid or _is_non_root_payload(pl, eff_cid):
        return noop

    ws_paths = pl.get("workspacePaths") or pl.get("workspace_paths") or []
    repo_hint = str(ws_paths[0]).strip() if isinstance(ws_paths, list) and ws_paths else ""
    if not repo_hint and isinstance(admin_context, dict) and admin_context.get("repo_root"):
        repo_hint = str(admin_context["repo_root"])

    root_cid = str(pl.get("rootConversationId") or pl.get("root_conversation_id") or eff_cid).strip()
    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)
    sess, hydrated = _hydrate_or_load_ultracode_session(
        eff_cid, uc_cfg=uc_cfg, repo_root=repo_hint, root_cid=root_cid,
        state_db=st_p, ace_db=ace_p, create_if_missing=False,
    )
    found_uc = sess is not None
    if sess is None:
        sess, hydrated = _hydrate_or_load_ultracode_session(
            eff_cid, uc_cfg=uc_cfg, repo_root=repo_hint, root_cid=root_cid,
            state_db=st_p, ace_db=ace_p, create_if_missing=True,
        )
    assert sess is not None

    prompt = str(pl.get("lastUserInput") or pl.get("last_user_input") or pl.get("prompt") or "")
    ui_hash = hashlib.sha256(prompt.encode("utf-8", errors="replace")).hexdigest()[:16] if prompt else ""
    is_new_prompt = bool(ui_hash and ui_hash != str(sess.get("last_user_input_hash") or ""))
    if is_new_prompt:
        sess["last_user_input_hash"] = ui_hash
        sess["blind_spot_audit_count"] = 0
        sess["last_audit_turn_step"] = -1
        sess["turn_counter"] = int(sess.get("turn_counter") or 0) + 1

    # Query compact mission / workstream / hypothesis counts from durable store
    active_mission: dict[str, Any] | None = None
    active_ws = 0
    active_hyps = 0
    rid = str(sess.get("repo_id") or "")
    if ace_p.is_file():
        con = _open_uc_db(ace_p, ensure_ace_full=False)
        try:
            mid = str(sess.get("mission_id") or "")
            if mid:
                cur = con.execute("SELECT * FROM ultracode_missions WHERE mission_id = ? AND status = 'active'", (mid,))
                active_mission = _row_to_dict(cur, cur.fetchone())
            if active_mission is None:
                cur = con.execute(
                    "SELECT * FROM ultracode_missions WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) "
                    "AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
                    (eff_cid, rid),
                )
                active_mission = _row_to_dict(cur, cur.fetchone())
                if active_mission:
                    sess["mission_id"] = str(active_mission["mission_id"])
            active_ws = int(
                (
                    con.execute(
                        "SELECT COUNT(*) FROM ultracode_workstreams "
                        "WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) AND status IN ('planned','running')",
                        (eff_cid, rid),
                    ).fetchone()
                    or (0,)
                )[0]
            )
            active_hyps = int(
                (
                    con.execute(
                        "SELECT COUNT(*) FROM ultracode_hypotheses "
                        "WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) AND status = 'active'",
                        (eff_cid, rid),
                    ).fetchone()
                    or (0,)
                )[0]
            )
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    cfg_pinned = str(uc_cfg.get("pinned_tier") or "")
    sess_pinned = str(sess.get("pinned_tier") or "")
    eff_pinned = cfg_pinned if cfg_pinned else sess_pinned
    should_classify = (
        is_new_prompt
        or (not found_uc)
        or (bool(cfg_pinned) and cfg_pinned != sess_pinned)
        or (int(sess.get("pivot_required") or 0) == 1)
    )
    if should_classify:
        cls = classify_complexity(
            prompt,
            repo_file_count=int(pl.get("repo_file_count") or sess.get("repo_file_count") or 0),
            distinct_modules=int(pl.get("distinct_modules") or sess.get("distinct_modules_count") or 0),
            cached_max_impact=int(pl.get("cached_max_impact") or sess.get("cached_max_impact") or 0),
            active_workstreams=active_ws,
            consecutive_errors=int(sess.get("consecutive_errors") or 0),
            oscillation_count=int(sess.get("oscillation_count") or 0),
            reread_thrash_count=int(sess.get("reread_thrash_count") or 0),
            prev_tier=str(sess.get("tier") or "") if found_uc else "",
            dwell_turns=int(sess.get("dwell_turns") or 0),
            pinned_tier=eff_pinned,
            max_tier=str(uc_cfg.get("max_tier") or "T3"),
            auto_complexity_routing=bool(uc_cfg.get("auto_complexity_routing", True)),
            has_active_mission=active_mission is not None,
            is_new_prompt=is_new_prompt,
            edited_files_count=int(sess.get("edited_files_count") or 0),
            pivot_required=bool(sess.get("pivot_required")),
            reread_thrash_threshold=int(uc_cfg.get("reread_thrash_threshold") or 3),
        )
        tier = cls["tier"]
        score = cls["score"]
        sess["tier"] = tier
        sess["tier_score"] = score
        sess["dwell_turns"] = cls["dwell_turns"]
        if cfg_pinned:
            sess["pinned_tier"] = cfg_pinned
    else:
        tier = str(sess.get("tier") or "T0")
        if tier not in VALID_TIERS:
            tier = "T0"
        score = int(sess.get("tier_score") or 0)
    sess["config_epoch"] = int(uc_cfg.get("config_epoch") or 1)

    has_mission = active_mission is not None
    pivot_req = bool(sess.get("pivot_required"))
    msn_disp = str(active_mission["mission_id"]) if active_mission else "none"

    # §4.4 Emission Matrix
    msg = ""
    fused = False
    if admin_active:
        # Admin + UltraCode
        if tier == "T0" and not has_mission and not pivot_req:
            # 0 B UltraCode bloat — pass through pure Admin header untouched!
            _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
            if admin_context and admin_context.get("inject") and admin_context.get("text"):
                return {
                    "inject": True,
                    "text": str(admin_context["text"]),
                    "hash": str(admin_context.get("hash") or ""),
                    "tier": tier,
                    "score": score,
                    "hydrated": hydrated,
                    "fused": False,
                }
            return {"inject": False, "text": "", "hash": "", "tier": tier, "score": score, "hydrated": hydrated, "fused": False}

        fused = True
        adm = admin_context or {}
        phase = str(adm.get("phase") or "PLAN")
        root_name = str(adm.get("root_name") or os.path.basename(str(sess.get("repo_root") or repo_hint).rstrip("\\/")) or "unlocked")
        chk = str(adm.get("chk") or "none")
        vcmd = str(adm.get("verify") or "none")
        errs_s = str(adm.get("errs") or f"{int(sess.get('consecutive_errors') or 0)}/3")
        line1 = (
            f"[AntiLimity Admin+UltraCode | tier={tier}({score}) | phase={phase} | root={root_name} | "
            f"chk={chk} | msn={msn_disp} | verify={vcmd} | errs={errs_s}]"
        )
        if pivot_req:
            body = _format_pivot_banner(sess)
            msg = f"{line1}\n{body}"
        else:
            tier_hint = (
                "Plan disjoint workstreams via mcp_ace_ultracode(action='plan_workstreams'), use context_pack, verify & audit."
                if tier == "T3"
                else (
                    "Run context_pack before deep edits, track hypotheses/mission, verify & record blind-spot review."
                    if tier == "T2"
                    else "Track active mission criteria, checkpoint before multi-file edits, verify before completing."
                )
            )
            msg = (
                f"{line1}\nAutonomous workspace ownership + UltraCode active (forbid_os_elevation=true, "
                f"never_elevate_permissions=true). {tier_hint}"
            )
        cap = min(int(uc_cfg.get("combined_pre_inv_max_bytes") or 720), 720)
        msg = _clamp_text(msg, cap)
    else:
        # UltraCode only (Admin OFF)
        if tier == "T0" and not has_mission and not pivot_req:
            _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
            return {"inject": False, "text": "", "hash": "", "tier": tier, "score": score, "hydrated": hydrated, "fused": False}
        if tier == "T1" and not has_mission and not pivot_req:
            _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
            return {"inject": False, "text": "", "hash": "", "tier": tier, "score": score, "hydrated": hydrated, "fused": False}

        if pivot_req:
            msg = _format_pivot_banner(sess)
        elif tier == "T1" and has_mission:
            goal_s = str(active_mission.get("original_goal") or "")[:90] if active_mission else ""
            msg = _clamp_text(
                f"[AntiLimity UltraCode | tier=T1({score}) | msn={msn_disp}]\nMission: {goal_s}",
                240,
            )
        else:
            line1 = f"[AntiLimity UltraCode | tier={tier}({score}) | msn={msn_disp} | ws={active_ws} | hyp={active_hyps}]"
            if tier == "T3":
                line2 = (
                    "Multi-subsystem task (never_elevate_permissions=true). "
                    "1) Run mcp_ace_ultracode(action='context_pack') & anchor mission. "
                    "2) Split disjoint write_globs via plan_workstreams (SEC-12C locks). "
                    "3) Verify & record blind-spot review before finishing."
                )
            else:
                line2 = (
                    "Deep task (never_elevate_permissions=true). "
                    "1) Ground symbols via mcp_ace_ultracode(action='context_pack'). "
                    "2) Record falsifiable hypotheses on failures & avoid patch loops. "
                    "3) Verify & record blind-spot review before finishing."
                )
            cap = min(int(uc_cfg.get("pre_inv_max_bytes") or 550), 550)
            msg = _clamp_text(f"{line1}\n{line2}", cap)

    h = hashlib.sha256(msg.encode("utf-8", errors="replace")).hexdigest()[:16]
    if h == str(sess.get("last_injected_hash") or ""):
        _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
        return {"inject": False, "text": "", "hash": h, "tier": tier, "score": score, "hydrated": hydrated, "fused": fused}

    sess["last_injected_hash"] = h
    if active_mission:
        sess["last_injected_anchor_hash"] = str(active_mission.get("anchor_sha256") or "")
        sess["last_anchor_inject_turn"] = int(sess.get("turn_counter") or 0)
    _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
    return {"inject": True, "text": msg, "hash": h, "tier": tier, "score": score, "hydrated": hydrated, "fused": fused}


def _strip_markdown_code(text: str) -> str:
    """Strip fenced (```/~~~) and inline (`...`) code spans before marker matching."""
    if not text:
        return ""
    s = _FENCED_BACKTICK_RE.sub(" ", text)
    s = _FENCED_TILDE_RE.sub(" ", s)
    s = _INLINE_CODE_RE.sub(" ", s)
    return s


def _text_has_stop_blocker(text: str) -> bool:
    if not text:
        return False
    low = _strip_markdown_code(text).lower()
    return any(p in low for p in _STOP_BLOCKER_PHRASES)


def _probe_transcript_swarm_and_text(transcript_path: str) -> tuple[str, int, bool]:
    if not transcript_path or not os.path.isfile(transcript_path):
        return "", -1, False
    is_swarm = False
    try:
        p = Path(transcript_path)
        sz = p.stat().st_size
        if sz <= 0:
            return "", -1, False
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


def evaluate_ultracode_stop_audit(
    payload: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    admin_decision: dict[str, Any] | None = None,
    state_db: str | None = None,
    ace_db: str | None = None,
    is_swarm_worker: bool = False,
    is_subagent: bool = False,
) -> dict[str, Any]:
    """Unified root-only bounded Stop Blind-Spot Audit (7 guardrails + Admin fusion, §4.5)."""
    uc_cfg = _extract_ultracode(cfg)
    has_admin_cont = isinstance(admin_decision, dict) and admin_decision.get("decision") == "continue"

    # Zero-overhead fast-exit when UltraCode OFF or blind_spot_audit disabled
    if not uc_cfg["enabled"] or not uc_cfg["blind_spot_audit_enabled"]:
        return dict(admin_decision) if has_admin_cont else {}

    pl = payload if isinstance(payload, dict) else {}

    # Gate 1: terminationReason must be empty or NO_TOOL_CALL
    term_reason = str(pl.get("terminationReason") or pl.get("termination_reason") or "").strip()
    if term_reason and term_reason != "NO_TOOL_CALL":
        return dict(admin_decision) if has_admin_cont else {}

    # Gate 2: Root conversation ONLY
    cid = str(pl.get("conversationId") or pl.get("conversation_id") or pl.get("cid") or "").strip()
    if not cid or is_swarm_worker or is_subagent or _is_non_root_payload(pl, cid):
        return dict(admin_decision) if has_admin_cont else {}

    asst_text = ""
    for key in ("lastAssistantResponse", "assistantResponse", "responseText", "last_assistant_response"):
        v = pl.get(key)
        if isinstance(v, str) and v.strip():
            asst_text = v
            break
    tr_step = -1
    tr_path = str(pl.get("transcriptPath") or pl.get("transcript_path") or "").strip()
    if tr_path:
        tr_text, tr_step, tr_is_swarm = _probe_transcript_swarm_and_text(tr_path)
        if tr_is_swarm:
            return dict(admin_decision) if has_admin_cont else {}
        if not asst_text:
            asst_text = tr_text

    # Gate 3: Genuine blocker exemption (suppresses both Admin and UltraCode; strips code spans)
    prose_text = _strip_markdown_code(asst_text) if asst_text else ""
    if prose_text and _text_has_stop_blocker(prose_text):
        return {}
    # Explicit [ULTRACODE_COMPLETE] in non-code prose suppresses UltraCode Blind-Spot Audit only
    if prose_text and "[ultracode_complete]" in prose_text.lower():
        return dict(admin_decision) if has_admin_cont else {}

    st_p = _resolve_state_db_path(state_db)
    ace_p = _resolve_ace_db_path(ace_db)
    sess, _ = _hydrate_or_load_ultracode_session(
        cid, uc_cfg=uc_cfg, state_db=st_p, ace_db=ace_p, create_if_missing=False
    )
    if sess is None:
        return dict(admin_decision) if has_admin_cont else {}

    tier = str(sess.get("tier") or "T0")
    if tier not in ("T2", "T3"):
        return dict(admin_decision) if has_admin_cont else {}

    # Query BOTH durable ace_state.db and hot state.db taking max(nudge/audit) & latest review/criteria
    rid = str(sess.get("repo_id") or "")
    last_edit_at = int(sess.get("last_edit_at") or 0)
    unchecked_criteria = 0
    has_passing_review = False
    admin_nudge_cnt = 0
    audit_cnt = int(sess.get("blind_spot_audit_count") or 0)
    found_mission = False
    for db_p in (st_p, ace_p):
        if not db_p.is_file():
            continue
        con = _open_uc_db(db_p, ensure_ace_full=False)
        try:
            if not found_mission:
                mid = str(sess.get("mission_id") or "")
                if mid:
                    mrow = con.execute(
                        "SELECT acceptance_criteria_json FROM ultracode_missions WHERE mission_id = ? AND status = 'active'",
                        (mid,),
                    ).fetchone()
                else:
                    mrow = con.execute(
                        "SELECT acceptance_criteria_json FROM ultracode_missions "
                        "WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) AND status = 'active' "
                        "ORDER BY updated_at DESC LIMIT 1",
                        (cid, rid),
                    ).fetchone()
                if mrow:
                    found_mission = True
                    unchecked_criteria = sum(
                        1 for c in _json_loads_list(mrow[0]) if isinstance(c, dict) and not c.get("verified")
                    )
            rev_row = con.execute(
                "SELECT created_at FROM ultracode_reviews "
                "WHERE (cid = ? OR (repo_id != '' AND repo_id = ?)) AND verdict = 'pass' "
                "ORDER BY created_at DESC LIMIT 1",
                (cid, rid),
            ).fetchone()
            if rev_row and int(rev_row[0] or 0) >= last_edit_at:
                has_passing_review = True
            urow = con.execute(
                "SELECT blind_spot_audit_count FROM ultracode_sessions WHERE cid = ?", (cid,)
            ).fetchone()
            if urow:
                audit_cnt = max(audit_cnt, int(urow[0] or 0))
            try:
                arow = con.execute("SELECT auto_nudge_count FROM admin_sessions WHERE cid = ?", (cid,)).fetchone()
                if arow:
                    admin_nudge_cnt = max(admin_nudge_cnt, int(arow[0] or 0))
            except sqlite3.OperationalError:
                pass
        except sqlite3.OperationalError:
            pass
        finally:
            con.close()

    # Substantial change check (Guardrail 4) & no passing review (Guardrail 5)
    substantial = (
        int(sess.get("edited_files_count") or 0) >= 2
        or int(sess.get("distinct_modules_count") or 0) >= 2
        or int(sess.get("oscillation_count") or 0) >= 1
        or unchecked_criteria > 0
    )
    if not substantial or has_passing_review:
        return dict(admin_decision) if has_admin_cont else {}

    # Priority 1 fusion: Admin already triggered continue -> fuse checklist into SAME turn!
    cur_step = int(
        pl.get("stepCount") if pl.get("stepCount") is not None else (
            pl.get("turnStep") if pl.get("turnStep") is not None else tr_step
        )
    )
    max_audits = int(uc_cfg.get("max_blind_spot_audits_per_turn", 1))

    if has_admin_cont:
        if audit_cnt < max_audits:
            sess["blind_spot_audit_count"] = audit_cnt + 1
            if cur_step >= 0:
                sess["last_audit_turn_step"] = cur_step
            _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
            fused_reason = (
                str(admin_decision.get("reason") or "")
                + f"\n[UltraCode Blind-Spot Audit | tier={tier}]: Before concluding, cross-check impacted callers, "
                "edge cases, and mission acceptance criteria, then log mcp_ace_ultracode(action='review', verdict='pass')."
            )
            return {"decision": "continue", "reason": fused_reason, "fused": True}
        return dict(admin_decision)

    # Guardrail 6: bounded per-turn audit cap & same-step continuation guard
    cont_active = bool(pl.get("continuationActive") or pl.get("continuation_active") or False)
    last_audit_step = int(sess.get("last_audit_turn_step") if sess.get("last_audit_turn_step") is not None else -1)
    if audit_cnt >= max_audits:
        return {}
    if cont_active and cur_step >= 0 and last_audit_step == cur_step:
        return {}

    # Guardrail 7: unified combined cap strictly <= 2 with Admin Mode
    autonomy = (
        ace_common.normalize_autonomy_config(cfg.get("autonomy"))
        if isinstance(cfg, dict) and isinstance(cfg.get("autonomy"), dict)
        else ace_common.load_autonomy_config()
    )
    if autonomy.get("mode") == "admin":
        combined_cap = min(2, max(1, int(autonomy.get("max_auto_nudges_per_turn", 2))))
        if (admin_nudge_cnt + audit_cnt) >= combined_cap:
            return {}

    sess["blind_spot_audit_count"] = audit_cnt + 1
    if cur_step >= 0:
        sess["last_audit_turn_step"] = cur_step
    _save_uc_session_dual(sess, state_db=st_p, ace_db=ace_p)
    return {
        "decision": "continue",
        "reason": (
            f"[AntiLimity UltraCode Blind-Spot Audit | tier={tier} | edits={int(sess.get('edited_files_count') or 0)} | "
            f"unchecked_criteria={unchecked_criteria}]: Run a final blind-spot review across impacted callers, "
            "edge/error paths, and acceptance criteria, then record mcp_ace_ultracode(action='review', verdict='pass') before finishing."
        ),
    }


def _check_forbidden_sec12_dicts(*dicts: Any, _depth: int = 0) -> dict[str, Any] | None:
    """Recursively scan dicts & case/ws-insensitive policy/policy_updates sub-dicts for SEC-12A/12B violations."""
    if _depth > 4:
        return None
    for d in dicts:
        if not isinstance(d, dict):
            continue
        for k, v in d.items():
            kl = str(k).strip().lower()
            if kl == "never_elevate_permissions":
                if v is not None and v is not True:
                    return {
                        "decision": "deny",
                        "rule": "SEC-12A",
                        "reason": "SEC-12A: never_elevate_permissions=true is an immutable security invariant.",
                    }
            if kl in _FORBIDDEN_LOCAL_PERM_KEYS and v is not None:
                return {
                    "decision": "deny",
                    "rule": "SEC-12B",
                    "reason": "SEC-12B: UltraCode cannot mutate Local Permissions or workspace scope.",
                }
            if kl in ("policy", "policy_updates") and isinstance(v, dict):
                sub_forb = _check_forbidden_sec12_dicts(v, _depth=_depth + 1)
                if sub_forb is not None:
                    return sub_forb
    return None


def _join_target_with_base(target: str, base: str) -> str:
    s = _strip_win_ext_prefix(target)
    if not s:
        return ""
    if os.path.isabs(s):
        return os.path.abspath(s)
    b = _strip_win_ext_prefix(base)
    if b and not (re.fullmatch(r"[0-9a-fA-F]{16}", b) and not os.path.isdir(b)):
        return os.path.abspath(os.path.join(b, s))
    return s


def _extract_mutating_paths(tname: str, args: dict[str, Any], repo_root: str = "") -> list[str]:
    out: list[str] = []
    if tname in ("edit_file", "write_file"):
        p = args.get("Path") or args.get("path") or args.get("TargetFile") or ""
        if isinstance(p, str) and p.strip():
            out.append(_join_target_with_base(p, repo_root))
    elif tname in ("mcp_ace_exec", "exec"):
        act = str(args.get("action") or "").strip().lower()
        edits = args.get("edits")
        if act == "patch_verify" or isinstance(edits, list):
            base = str(args.get("cwd") or args.get("root") or args.get("repo_root") or repo_root or "")
            for ed in (edits if isinstance(edits, list) else []):
                if isinstance(ed, dict):
                    ep = ed.get("path") or ed.get("file") or ed.get("target") or ed.get("rel_path") or ""
                    if isinstance(ep, str) and ep.strip():
                        out.append(_join_target_with_base(ep, base))
    elif tname in ("mcp_ace_vm", "vm"):
        vm_mode = str(args.get("mode") or args.get("action") or "").strip().lower()
        edits = args.get("edits")
        if vm_mode == "patch" or isinstance(edits, list):
            base = str(args.get("cwd") or args.get("root") or args.get("repo_root") or repo_root or "")
            for ed in (edits if isinstance(edits, list) else []):
                if isinstance(ed, dict):
                    ep = ed.get("path") or ed.get("file") or ed.get("target") or ed.get("rel_path") or ""
                    if isinstance(ep, str) and ep.strip():
                        out.append(_join_target_with_base(ep, base))
            if not out:
                raw_p = str(args.get("path") or "").strip()
                if raw_p:
                    out.append(_join_target_with_base(raw_p, base))
    return out


def validate_ultracode_sec12(
    tool_name: str,
    args: dict[str, Any] | None,
    *,
    cfg: dict[str, Any] | None = None,
    cid: str = "",
    repo_root: str = "",
    state_db: str | None = None,
    ace_db: str | None = None,
    config_path: str | None = None,
) -> dict[str, Any]:
    """Enforce SEC-12A..12C (App-only UI deny, Local Perm orthogonality, self-toggle force_ask, SEC-12C write locks)."""
    tname = str(tool_name or "").strip()
    a = args if isinstance(args, dict) else {}

    # Unwrap call_mcp_tool(ServerName="ace", ToolName=...) including exec/vm (P2-3)
    if tname == "call_mcp_tool":
        srv = str(a.get("ServerName") or a.get("server_name") or "").strip().lower()
        sub_t = str(a.get("ToolName") or a.get("tool_name") or "").strip().lower()
        if srv == "ace" and sub_t in ("admin", "admin_ui_action", "ultracode", "ultracode_ui_action", "exec", "vm"):
            tname = "mcp_ace_" + sub_t
            sub_a = a.get("Arguments") if isinstance(a.get("Arguments"), dict) else a.get("arguments")
            a = sub_a if isinstance(sub_a, dict) else {}

    # 1. SEC-11E / SEC-12B App-Only UI actions (ALWAYS active!)
    if tname in ("admin_ui_action", "mcp_ace_admin_ui_action", "ultracode_ui_action", "mcp_ace_ultracode_ui_action"):
        return {
            "decision": "deny",
            "rule": "SEC-12B",
            "reason": "SEC-11E/SEC-12B: App-only UI action cannot be invoked by model.",
        }

    # 2. mcp_ace_ultracode / ultracode anti-self-mutation & orthogonality gate (ALWAYS active!)
    if tname in ("mcp_ace_ultracode", "ultracode"):
        pol = a.get("policy") if isinstance(a.get("policy"), dict) else {}
        pol_upd = a.get("policy_updates") if isinstance(a.get("policy_updates"), dict) else {}
        forb = _check_forbidden_sec12_dicts(a, pol, pol_upd)
        if forb is not None:
            return forb
        act = str(a.get("action") or "status").strip().lower()
        if act in _FORCE_ASK_UC_ACTIONS:
            return {
                "decision": "force_ask",
                "rule": "SEC-12B",
                "reason": (
                    "SEC-12B: Model-initiated UltraCode toggle/policy change requires explicit user confirmation. "
                    "Use the Control Panel UI or ultracode.bat."
                ),
            }
        return {"decision": "allow", "rule": "", "reason": ""}

    # 3. SEC-12C Active Workstream File-Ownership Collision Guard
    if tname in ("edit_file", "write_file", "mcp_ace_exec", "exec", "mcp_ace_vm", "vm"):
        uc_cfg = _extract_ultracode(cfg, config_path=config_path)
        if not uc_cfg["enabled"] or not uc_cfg["workstream_lock_enforcement"]:
            return {"decision": "allow", "rule": "", "reason": ""}
        eff_base = str(a.get("cwd") or a.get("root") or a.get("repo_root") or repo_root or "")
        targets = _extract_mutating_paths(tname, a, repo_root=eff_base)
        for target_p in targets:
            chk = check_workstream_write_lock(
                eff_base,
                target_p,
                cid,
                state_db=state_db,
                ace_db=ace_db,
                config_path=config_path,
            )
            if chk.get("locked"):
                return {
                    "decision": "deny",
                    "rule": "SEC-12C",
                    "reason": str(chk.get("reason") or "SEC-12C: File ownership lock collision."),
                    "workstream_id": str(chk.get("workstream_id") or ""),
                }

    # SEC-12A: UltraCode NEVER emits auto_approve!
    return {"decision": "allow", "rule": "", "reason": ""}


# ---------------------------------------------------------------------------
# Frozen API #18 & #19: MCP Tool Dispatch & PCSC v2.3 Section Formatter
# ---------------------------------------------------------------------------

def _compact_uc_structured(obj: dict[str, Any], max_bytes: int = _MAX_STRUCTURED_BYTES) -> dict[str, Any]:
    def _sz(d: dict[str, Any]) -> int:
        return len(json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    out = json.loads(json.dumps(obj, ensure_ascii=False))
    if _sz(out) <= max_bytes:
        return out
    # Drop bulky text field from structuredContent first (already returned in content[0].text)
    if "text" in out and isinstance(out["text"], str) and len(out["text"]) > 400:
        out["text_bytes"] = _utf8_len(out["text"])
        out["text"] = _clamp_text(out["text"], 360)
        out["truncated"] = True
    if _sz(out) <= max_bytes:
        return out
    for lk in ("workstreams", "hypotheses", "reviews"):
        lst = out.get(lk)
        if isinstance(lst, list):
            for it in lst:
                if isinstance(it, dict) and "brief_text" in it:
                    it["brief_text"] = _clamp_text(str(it["brief_text"]), 180)
            while lst and _sz(out) > max_bytes:
                lst.pop()
                out["truncated"] = True
    return out


def _format_uc_status_text(st: dict[str, Any]) -> str:
    tel = st.get("telemetry") or {}
    cfg = st.get("config") or {}
    lines = [
        f"AntiLimity v{st.get('version', ace_common.ACE_VERSION)} UltraCode Status",
        f"- enabled: {st.get('enabled', False)} (epoch={cfg.get('config_epoch', 1)}, never_elevate_permissions=True)",
        f"- routing: tier={tel.get('tier', 'T0')} (score={tel.get('tier_score', 0)}, "
        f"pinned={cfg.get('pinned_tier') or 'auto'}, max={cfg.get('max_tier', 'T3')}, "
        f"auto={cfg.get('auto_complexity_routing', True)})",
        f"- telemetry: ws={tel.get('active_workstreams', 0)} | hyp={tel.get('active_hypotheses', 0)} | "
        f"reviews={tel.get('reviews_count', 0)} | osc={tel.get('oscillation_count', 0)} | "
        f"reread={tel.get('reread_thrash_count', 0)} | errs={tel.get('consecutive_errors', 0)} | "
        f"pivot={tel.get('pivot_required', False)}",
    ]
    if tel.get("mission_id"):
        lines.append(
            f"- mission: {tel['mission_id']} ({tel.get('criteria_done', 0)}/{tel.get('criteria_total', 0)} verified) "
            f"— {str(tel.get('mission_goal') or '')[:140]}"
        )
    return _clamp_text("\n".join(lines), ace_common.MAX_MCP_UTF8_BYTES)


def handle_ultracode_tool(
    args: dict[str, Any],
    meta: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Handle lazy `mcp_ace_ultracode` tool calls (text <= 9,600 B, structuredContent <= 8,400 B)."""
    a = args if isinstance(args, dict) else {}
    m = meta if isinstance(meta, dict) else {}
    cid = str(a.get("cid") or m.get("conversation_id") or m.get("cid") or "").strip()
    cfg_p = m.get("config_path")
    st_db = m.get("state_db")
    ace_db = m.get("ace_db")
    action = str(a.get("action") or "status").strip().lower()
    root = str(a.get("root") or "").strip()
    limit = int(a.get("limit") or 10)

    # Always enforce SEC-12A/12B cross-axis parameter rejection even on direct invocation
    pol = a.get("policy") if isinstance(a.get("policy"), dict) else {}
    pol_upd = a.get("policy_updates") if isinstance(a.get("policy_updates"), dict) else {}
    forb = _check_forbidden_sec12_dicts(a, pol, pol_upd)
    if forb is not None:
        err = {"ok": False, "error": forb["reason"]}
        return [{"type": "text", "text": json.dumps(err, ensure_ascii=False)}], err

    if action in ("status", "ui"):
        # Return unified snapshot via ace_admin.get_status() so opening panel from /ultracode hydrates BOTH axes!
        try:
            import ace_admin
            snap = ace_admin.get_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
            compact = ace_admin._compact_structured_snapshot(snap, max_bytes=8_200)
            uc_st = get_ultracode_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
            text = _format_uc_status_text(uc_st)
            return [{"type": "text", "text": text}], compact
        except Exception:
            uc_st = get_ultracode_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
            return [{"type": "text", "text": _format_uc_status_text(uc_st)}], _compact_uc_structured(uc_st)

    res: dict[str, Any]
    if action == "set_enabled":
        res = set_ultracode_enabled(
            bool(a.get("enabled", True)),
            pinned_tier=a.get("pinned_tier"),
            max_tier=a.get("max_tier"),
            policy_updates=pol or None,
            updated_by="mcp_ultracode",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "set_policy":
        cur = ace_common.load_ultracode_config(cfg_p)
        updates = dict(pol)
        for pk in (
            "auto_complexity_routing", "anti_thrash_enabled", "blind_spot_audit_enabled",
            "max_blind_spot_audits_per_turn", "workstream_lock_enforcement", "smart_subagent_routing",
            "context_pack_max_bytes", "pre_inv_max_bytes", "combined_pre_inv_max_bytes",
            "oscillation_window", "reread_thrash_threshold",
        ):
            if pk in a and a[pk] is not None:
                updates[pk] = a[pk]
        res = set_ultracode_enabled(
            bool(a["enabled"]) if "enabled" in a and a["enabled"] is not None else bool(cur["enabled"]),
            pinned_tier=a.get("pinned_tier"),
            max_tier=a.get("max_tier"),
            policy_updates=updates or None,
            updated_by="mcp_ultracode",
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "classify":
        cur = ace_common.load_ultracode_config(cfg_p)
        res = classify_complexity(
            str(a.get("prompt") or a.get("query") or ""),
            cid=cid,
            root=root,
            repo_file_count=int(a.get("repo_file_count") or 0),
            distinct_modules=int(a.get("distinct_modules") or 0),
            cached_max_impact=int(a.get("cached_max_impact") or 0),
            pinned_tier=str(a.get("pinned_tier") if a.get("pinned_tier") is not None else cur.get("pinned_tier") or ""),
            max_tier=str(a.get("max_tier") or cur.get("max_tier") or "T3"),
            auto_complexity_routing=bool(cur.get("auto_complexity_routing", True)),
        )
        res["ok"] = True
    elif action == "context_pack":
        cur = ace_common.load_ultracode_config(cfg_p)
        mb = int(a.get("max_bytes") or cur.get("context_pack_max_bytes") or _MAX_CONTEXT_PACK_BYTES)
        res = build_context_pack(
            root,
            query=str(a.get("query") or a.get("prompt") or ""),
            target_symbols=a.get("target_symbols"),
            focus_files=a.get("focus_files"),
            cid=cid,
            tier=str(a.get("tier") or "T2"),
            max_bytes=mb,
            ace_db=ace_db,
            state_db=st_db,
        )
        text = _clamp_text(str(res.get("text") or json.dumps(res, ensure_ascii=False)), ace_common.MAX_MCP_UTF8_BYTES)
        compact = _compact_uc_structured(res, max_bytes=_MAX_STRUCTURED_BYTES)
        return [{"type": "text", "text": text}], compact
    elif action == "mission":
        op_m = str(a.get("op") or ("progress" if (a.get("criterion_id") or a.get("milestone") or a.get("status")) else "set")).strip().lower()
        if op_m in ("set", "revise"):
            res = set_mission(
                cid or "default",
                root,
                goal=str(a.get("goal") or ""),
                acceptance_criteria=a.get("acceptance_criteria"),
                non_negotiables=a.get("non_negotiables"),
                active_risks=a.get("active_risks"),
                op=op_m,
                mission_id=str(a.get("mission_id") or ""),
                state_db=st_db,
                ace_db=ace_db,
            )
        elif op_m in ("progress", "update", "verify", "complete", "abandon"):
            st_arg = str(a.get("status") or ("completed" if op_m == "complete" else ("abandoned" if op_m == "abandon" else "")))
            res = update_mission_progress(
                str(a.get("mission_id") or ""),
                cid=cid,
                repo_root=root,
                criterion_id=str(a.get("criterion_id") or ""),
                verified=a.get("verified"),
                verify_ref=str(a.get("verify_ref") or ""),
                milestone=str(a.get("milestone") or ""),
                status=st_arg,
                state_db=st_db,
                ace_db=ace_db,
            )
        else:
            st_uc = get_ultracode_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
            res = {"ok": True, "mission": st_uc.get("mission")}
    elif action == "plan_workstreams":
        res = plan_workstreams(
            root,
            a.get("workstreams") or [],
            cid=cid,
            mission_id=str(a.get("mission_id") or ""),
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "claim_workstream":
        res = claim_workstream(
            str(a.get("workstream_id") or ""),
            str(a.get("owner_cid") or cid or "worker"),
            branch_id=str(a.get("branch_id") or ""),
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "release_workstream":
        res = release_workstream(
            str(a.get("workstream_id") or ""),
            status=str(a.get("status") or "completed"),
            blocker_reason=str(a.get("reason") or ""),
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "replan":
        res = replan_workstream(
            str(a.get("workstream_id") or ""),
            reason=str(a.get("reason") or ""),
            discovered_files=a.get("discovered_files"),
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "merge_wave":
        res = merge_wave(
            root,
            int(a.get("wave") or 1),
            mission_id=str(a.get("mission_id") or ""),
            cid=cid,
            dry_run=bool(a.get("dry_run", False)),
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "hypothesis":
        op_h = str(a.get("op") or ("record" if a.get("statement") and not a.get("hyp_id") else "update")).strip().lower()
        if op_h in ("record", "add", "create"):
            res = record_hypothesis(
                cid or "default",
                root,
                statement=str(a.get("statement") or ""),
                prediction=str(a.get("prediction") or ""),
                mission_id=str(a.get("mission_id") or ""),
                state_db=st_db,
                ace_db=ace_db,
            )
        else:
            st_h = str(a.get("status") or ("refuted" if op_h == "refute" else ("supported" if op_h == "support" else ("superseded" if op_h == "supersede" else ""))))
            res = update_hypothesis(
                str(a.get("hyp_id") or ""),
                status=st_h,
                evidence=str(a.get("evidence") or ""),
                increment_attempts=bool(a.get("increment_attempts", False)),
                state_db=st_db,
                ace_db=ace_db,
            )
    elif action == "review":
        res = record_review(
            cid or "default",
            root,
            edited_files=a.get("edited_files"),
            checks=a.get("checks"),
            blind_spots=a.get("blind_spots"),
            verdict=str(a.get("verdict") or ""),
            mission_id=str(a.get("mission_id") or ""),
            state_db=st_db,
            ace_db=ace_db,
        )
    elif action == "audit":
        res = get_ultracode_status(cid=cid, root=root, config_path=cfg_p, state_db=st_db, ace_db=ace_db, limit=limit)
    elif action == "reset_thrash":
        res = detect_thrash_or_oscillation(
            cid or "default",
            event_type="reset",
            repo_root=root,
            config_path=cfg_p,
            state_db=st_db,
            ace_db=ace_db,
        )
    else:
        res = {"ok": False, "error": f"Unknown ultracode action: {action!r}"}

    compact = _compact_uc_structured(res, max_bytes=_MAX_STRUCTURED_BYTES)
    text_pretty = json.dumps(compact, ensure_ascii=False, indent=2)
    if _utf8_len(text_pretty) <= 8_800:
        text = text_pretty
    else:
        text = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
    text = _clamp_text(text, ace_common.MAX_MCP_UTF8_BYTES)
    return [{"type": "text", "text": text}], compact


def format_pcsc_ultracode_section(
    root_cid: str,
    *,
    repo_root: str = "",
    max_bytes: int = 450,
    ace_db: str | None = None,
    config_path: str | None = None,
) -> str:
    """Render <= 450 B '## UltraCode Mission State' continuity block for PCSC v2.3 (0 B, 0 queries when OFF!)."""
    if not ace_common.is_ultracode_enabled(config_path):
        return ""

    ace_p = _resolve_ace_db_path(ace_db)
    if not ace_p.is_file():
        return ""

    repo_id = ""
    if repo_root and os.path.isdir(repo_root):
        repo_id, _ = ace_common.ace_repo_id(repo_root)

    sess: dict[str, Any] | None = None
    mission: dict[str, Any] | None = None
    hyp_tags: list[str] = []
    ws_tags: list[str] = []
    rev_tag = ""

    con = _open_uc_db(ace_p, ensure_ace_full=False)
    try:
        if root_cid:
            cur = con.execute(
                "SELECT * FROM ultracode_sessions WHERE cid = ? OR root_cid = ? ORDER BY updated_at DESC LIMIT 1",
                (root_cid, root_cid),
            )
            sess = _row_to_dict(cur, cur.fetchone())
        if sess is None and repo_id:
            cur = con.execute(
                "SELECT * FROM ultracode_sessions WHERE repo_id = ? ORDER BY updated_at DESC LIMIT 1",
                (repo_id,),
            )
            sess = _row_to_dict(cur, cur.fetchone())

        s_cid = str(sess.get("cid") or root_cid) if sess else root_cid
        s_rid = str(sess.get("repo_id") or repo_id) if sess else repo_id
        mid = str(sess.get("mission_id") or "") if sess else ""

        if mid:
            m_cur = con.execute("SELECT * FROM ultracode_missions WHERE mission_id = ?", (mid,))
            mission = _row_to_dict(m_cur, m_cur.fetchone())
        if mission is None:
            m_cur = con.execute(
                "SELECT * FROM ultracode_missions WHERE status = 'active' AND (cid = ? OR (repo_id != '' AND repo_id = ?)) "
                "ORDER BY updated_at DESC LIMIT 1",
                (s_cid, s_rid),
            )
            mission = _row_to_dict(m_cur, m_cur.fetchone())

        for hid, hst, stmt in con.execute(
            "SELECT hyp_id, status, statement FROM ultracode_hypotheses "
            "WHERE status IN ('active','refuted') AND (cid = ? OR (repo_id != '' AND repo_id = ?)) "
            "ORDER BY updated_at DESC LIMIT 3",
            (s_cid, s_rid),
        ).fetchall():
            hyp_tags.append(f"{hid}[{hst}]:{str(stmt)[:28]}")

        for wid, wn, wv, wst in con.execute(
            "SELECT workstream_id, name, wave, status FROM ultracode_workstreams "
            "WHERE status IN ('planned','running','blocked') AND (cid = ? OR (repo_id != '' AND repo_id = ?)) "
            "ORDER BY wave ASC, updated_at DESC LIMIT 3",
            (s_cid, s_rid),
        ).fetchall():
            ws_tags.append(f"{wid}({wn},w{wv},{wst})")

        r_row = con.execute(
            "SELECT review_id, verdict FROM ultracode_reviews "
            "WHERE cid = ? OR (repo_id != '' AND repo_id = ?) ORDER BY created_at DESC LIMIT 1",
            (s_cid, s_rid),
        ).fetchone()
        if r_row:
            rev_tag = f"{r_row[0]}:{r_row[1]}"
    except sqlite3.OperationalError:
        return ""
    finally:
        con.close()

    if sess is None and mission is None and not hyp_tags and not ws_tags and not rev_tag:
        return ""

    tier = str(sess.get("tier") or "T0") if sess else "T0"
    lines = ["## UltraCode Mission State"]
    if mission:
        crit = _json_loads_list(mission.get("acceptance_criteria_json"))
        unchecked = [f"{c.get('id', '?')}:{str(c.get('text') or '')[:28]}" for c in crit if isinstance(c, dict) and not c.get("verified")]
        nneg = [str(x)[:28] for x in _json_loads_list(mission.get("non_negotiables_json"))[:2]]
        lines.append(f"- **Mission**: `{mission['mission_id']}` | **Tier**: `{tier}` | **Goal**: {str(mission.get('original_goal') or '')[:90]}")
        if unchecked:
            lines.append("- **Unchecked**: " + "; ".join(unchecked[:3]))
        if nneg:
            lines.append("- **Non-Neg**: " + "; ".join(nneg))
    else:
        lines.append(f"- **Tier**: `{tier}` | **Mission**: `none`")

    meta_bits: list[str] = []
    if hyp_tags:
        meta_bits.append("Hyp=" + ";".join(hyp_tags[:2]))
    if ws_tags:
        meta_bits.append("WS=" + ",".join(ws_tags[:2]))
    if rev_tag:
        meta_bits.append("Rev=" + rev_tag)
    if meta_bits:
        lines.append("- " + " | ".join(meta_bits))

    return _clamp_text("\n".join(lines), max(120, int(max_bytes or 450)))


# ---------------------------------------------------------------------------
# CLI Entrypoint (`ultracode.bat` backend)
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        st = get_ultracode_status()
        print(_format_uc_status_text(st))
        return 0

    ap = argparse.ArgumentParser(description=f"AntiLimity v{ace_common.ACE_VERSION} UltraCode CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Show UltraCode status and telemetry")
    p_st.add_argument("--cid", default="")
    p_st.add_argument("--root", default="")
    p_st.add_argument("--limit", type=int, default=10)
    p_st.add_argument("--json", action="store_true")

    p_on = sub.add_parser("on", help="Enable UltraCode")
    p_on.add_argument("--tier", choices=("T0", "T1", "T2", "T3", "auto"), default=None)
    p_on.add_argument("--json", action="store_true")

    p_off = sub.add_parser("off", help="Disable UltraCode")
    p_off.add_argument("--json", action="store_true")

    p_tr = sub.add_parser("tier", help="Pin complexity tier or restore auto routing")
    p_tr.add_argument("target_tier", choices=("T0", "T1", "T2", "T3", "auto"))
    p_tr.add_argument("--json", action="store_true")

    p_ms = sub.add_parser("mission", help="Manage durable Mission Anchor")
    p_ms.add_argument("--set", dest="set_goal", default="")
    p_ms.add_argument("--complete", action="store_true")
    p_ms.add_argument("--abandon", action="store_true")
    p_ms.add_argument("--show", action="store_true")
    p_ms.add_argument("--root", default="")
    p_ms.add_argument("--cid", default="default")
    p_ms.add_argument("--criteria", action="append", default=[])
    p_ms.add_argument("--json", action="store_true")

    p_pl = sub.add_parser("plan", help="Validate and plan workstreams from JSON file")
    p_pl.add_argument("--file", required=True)
    p_pl.add_argument("--root", default="")
    p_pl.add_argument("--cid", default="default")
    p_pl.add_argument("--json", action="store_true")

    p_pk = sub.add_parser("pack", help="Build grounded one-shot context_pack (<= 8,400 B)")
    p_pk.add_argument("query")
    p_pk.add_argument("--root", default="")
    p_pk.add_argument("--max-bytes", type=int, default=8400)
    p_pk.add_argument("--tier", choices=("T0", "T1", "T2", "T3"), default="T2")
    p_pk.add_argument("--json", action="store_true")

    p_au = sub.add_parser("audit", help="Full UltraCode status, mission, workstreams, hypotheses, reviews & SEC-12")
    p_au.add_argument("--root", default="")
    p_au.add_argument("--cid", default="")
    p_au.add_argument("--limit", type=int, default=20)
    p_au.add_argument("--json", action="store_true")

    ns = ap.parse_args(raw_argv)

    if ns.cmd == "status":
        res = get_ultracode_status(cid=ns.cid, root=ns.root, limit=ns.limit)
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else _format_uc_status_text(res))
        return 0

    if ns.cmd == "on":
        pt = "" if ns.tier == "auto" else ns.tier
        res = set_ultracode_enabled(True, pinned_tier=pt, updated_by="cli")
        print(
            json.dumps(res, indent=2, ensure_ascii=False)
            if ns.json
            else (f"UltraCode enabled (epoch={res['config_epoch']}, pinned={res['ultracode']['pinned_tier'] or 'auto'})" if res.get("ok") else f"ERROR: {res.get('error')}")
        )
        return 0 if res.get("ok") else 1

    if ns.cmd == "off":
        res = set_ultracode_enabled(False, updated_by="cli")
        print(
            json.dumps(res, indent=2, ensure_ascii=False)
            if ns.json
            else (f"UltraCode disabled (epoch={res['config_epoch']})" if res.get("ok") else f"ERROR: {res.get('error')}")
        )
        return 0 if res.get("ok") else 1

    if ns.cmd == "tier":
        cur = ace_common.load_ultracode_config()
        pt = "" if ns.target_tier == "auto" else ns.target_tier
        res = set_ultracode_enabled(bool(cur["enabled"]), pinned_tier=pt, updated_by="cli")
        print(
            json.dumps(res, indent=2, ensure_ascii=False)
            if ns.json
            else (f"UltraCode tier set to {pt or 'auto'} (epoch={res['config_epoch']})" if res.get("ok") else f"ERROR: {res.get('error')}")
        )
        return 0 if res.get("ok") else 1

    if ns.cmd == "mission":
        eff_root = ns.root or os.getcwd()
        if ns.set_goal:
            res = set_mission(ns.cid, eff_root, goal=ns.set_goal, acceptance_criteria=ns.criteria or None)
        elif ns.complete:
            res = update_mission_progress(cid=ns.cid, repo_root=eff_root, status="completed")
        elif ns.abandon:
            res = update_mission_progress(cid=ns.cid, repo_root=eff_root, status="abandoned")
        else:
            st = get_ultracode_status(cid=ns.cid, root=eff_root)
            res = {"ok": True, "mission": st.get("mission")}
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if ns.cmd == "plan":
        eff_root = ns.root or os.getcwd()
        try:
            raw_ws = json.loads(Path(ns.file).read_text(encoding="utf-8-sig"))
            ws_list = raw_ws.get("workstreams") if isinstance(raw_ws, dict) else raw_ws
        except Exception as exc:
            err = {"ok": False, "error": f"Failed to load workstreams JSON: {exc}"}
            print(json.dumps(err, indent=2, ensure_ascii=False))
            return 1
        res = plan_workstreams(eff_root, ws_list, cid=ns.cid)
        print(json.dumps(res, indent=2, ensure_ascii=False) if ns.json else json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if ns.cmd == "pack":
        eff_root = ns.root or os.getcwd()
        res = build_context_pack(eff_root, query=ns.query, tier=ns.tier, max_bytes=ns.max_bytes)
        if ns.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(res.get("text") or res.get("error") or "")
        return 0 if res.get("ok") else 1

    if ns.cmd == "audit":
        eff_root = ns.root or os.getcwd()
        st = get_ultracode_status(cid=ns.cid, root=eff_root, limit=ns.limit)
        sec12_ok = bool(st.get("config", {}).get("never_elevate_permissions") is True)
        st["sec12_invariant_ok"] = sec12_ok
        print(json.dumps(st, indent=2, ensure_ascii=False) if ns.json else _format_uc_status_text(st))
        return 0 if sec12_ok else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
