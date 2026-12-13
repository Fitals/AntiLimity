#!/usr/bin/env python3
"""AntiLimity v0.1.4 Proof-Carrying State Capsule (PCSC v2.3) & Zero-Token Out-of-Band Recovery.

Capabilities:
  - pack_handoff(...) / build_pcsc(...): Promote ALL seen_files (`lines`, `symbol`,
    `contract`, `read_file`, `outline`) + focus_files via AST `enclosing_symbols_for_range()`
    with exact `[Lstart-Lend]` + per-symbol `body_sha256` (and legacy `body_sha1`),
    integrate Repo World Model 2.0 verified invariants + modified-symbols/active-invariants/
    unresolved-blockers sections, auto-embed 0-LLM-token Core Contract Cards
    (with `[guards: ...]` & literal/flag `const_val`), factor shared path prefixes (`@base:`),
    evict duplicate JSON from Markdown (stored in SQLite `handoff_capsules`), write full
    10-card capsule atomically to `<artifacts_dir>/ACE_HANDOFF_<id>.md`, and enforce
    STRICT HARD <= 8,400 B inline cutoff (guaranteeing <= 9,200 B brief with 0 `@h:xx` spills!).
  - extract_out_of_band(cid, ...): Recover structured state from cold/stale Antigravity
    conversations with ZERO LLM tokens spent.
  - verify_pcsc(handoff_id_or_text, ...): Pre-flight re-verify all per-symbol `body_sha256`
    (with transparent `body_sha1` fallback for v1.0/v2.0/v2.1 capsules), mtime/size,
    and Git HEAD anchors from SQLite `handoff_capsules` / `handoffs` (<15 ms warm).
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common
import ace_contracts
import ace_outliner

PCSC_SCHEMA_VERSION = "2.3"
MAX_PCSC_INLINE_BYTES = 8_400  # STRICT HARD CUTOFF (PCSC v2.3 <= 8,400 B -> guaranteed <= 9,200 B brief, 0 @h:xx spills!)
MAX_PCSC_FULL_ARTIFACT_BYTES = 12_200


def _resolve_state_db() -> Path:
    """Resolve active ace_state.db path, dynamically honoring ACE_CACHE_DIR env override."""
    if str(os.environ.get("ACE_CACHE_DIR", "") or "").strip():
        return ace_common.resolve_ace_cache_dir() / "ace_state.db"
    return Path(ace_common.ACE_STATE_DB)
AG_BASE_DIRS = [
    Path.home() / ".gemini" / "antigravity",
    Path.home() / ".gemini" / "antigravity-ide",
    Path.home() / ".gemini" / "antigravity-cli",
]
BRAIN_DIRS = [d / "brain" for d in AG_BASE_DIRS]
CONVERSATIONS_DIRS = [d / "conversations" for d in AG_BASE_DIRS]
AG_BASE_DIR = AG_BASE_DIRS[0]
BRAIN_DIR = BRAIN_DIRS[0]
CONVERSATIONS_DIR = CONVERSATIONS_DIRS[0]
MAX_GEN_BLOB_BYTES = 16 * 1024 * 1024  # 16 MiB blob immunity (protects against 511 MB blobs)

_SECRET_RE = re.compile(
    r"(?i)("
    r"ya29\.[A-Za-z0-9_\-.]{16,}|"
    r"Bearer\s+[A-Za-z0-9_\-.=:+/]{16,}|"
    r"sk-[A-Za-z0-9_\-]{16,}|"
    r"gh[pousr]_[A-Za-z0-9]{16,}|"
    r"AIza[0-9A-Za-z_\-]{20,}|"
    r"(?:oauth_token|access_token|refresh_token|api_key|client_secret|password|cookie)\s*[:=]\s*['\"]?[^\s'\",;}{]{8,}"
    r")"
)
_MANIFEST_FENCE_RE = re.compile(r"```json\s*(\{[^\n]*\"pcsc\"\s*:\s*\"[12]\.[0-9]+\"[\s\S]*?\})\s*```")
_PCSC2_TAG_RE = re.compile(r"<!--\s*PCSC/2\.[0-9]+\s+id=([A-Za-z0-9_-]+)\b")
_EXIT_CODE_RE = re.compile(r"Command exited with code (-?\d+)")
_ACE_EXEC_RE = re.compile(r"EXEC run_id=(\S+)\s+(rc=(-?\d+)|TIMEOUT)")
_ACE_DIAGNOSE_RE = re.compile(r"(?m)^\[ace_diagnose\s+([^\]]+)\]")
_ACE_VM_RE = re.compile(r"(?m)^\[ace_vm\s+([^\]]+)\]")


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _find_transcript_path(cid: str) -> Path:
    for bdir in BRAIN_DIRS:
        cand = bdir / cid / ".system_generated" / "logs" / "transcript.jsonl"
        if cand.is_file():
            return cand
    return BRAIN_DIRS[0] / cid / ".system_generated" / "logs" / "transcript.jsonl"


def _find_brain_dir(cid: str) -> Path | None:
    clean = str(cid or "").strip()
    if not clean or any(sep in clean for sep in ("/", "\\", "..", ":")):
        return None
    for bdir in BRAIN_DIRS:
        cand = bdir / clean
        if (cand / ".system_generated" / "logs" / "transcript.jsonl").is_file():
            return cand
    for bdir in BRAIN_DIRS:
        cand = bdir / clean
        if cand.is_dir():
            return cand
    return None


def resolve_handoff_artifacts_dir(
    artifacts_dir: str | Path | None,
    root_cid: str = "",
) -> Path:
    """Resolve a writable disk directory for PCSC v2 handoff capsules.

    Priority:
      1. Explicit non-empty `artifacts_dir`.
      2. Existing Antigravity brain directory (`Path.home()/.gemini/antigravity/brain/<root_cid>`).
      3. Portable temp fallback (`Path(tempfile.gettempdir()) / "ace_handoffs"`).
    """
    if artifacts_dir is not None and str(artifacts_dir).strip():
        return Path(artifacts_dir)
    cid = str(root_cid or "").strip()
    if cid and cid != "default":
        bdir = _find_brain_dir(cid)
        if bdir is not None and bdir.is_dir():
            return bdir
    return Path(tempfile.gettempdir()) / "ace_handoffs"


def _find_conv_db_path(cid: str) -> Path:
    for cdir in CONVERSATIONS_DIRS:
        cand = cdir / f"{cid}.db"
        if cand.is_file():
            return cand
    return CONVERSATIONS_DIRS[0] / f"{cid}.db"


def _redact_secrets(text: str) -> str:
    if not text:
        return ""
    return _SECRET_RE.sub("[REDACTED]", text)


def _clean_oneline(text: str, max_chars: int = 180) -> str:
    s = re.sub(r"\s+", " ", _redact_secrets(str(text or ""))).strip()
    if len(s) > max_chars:
        return s[: max_chars - 3] + "..."
    return s


def _parse_iso_ts(raw: str) -> float:
    s = str(raw or "").strip()
    if not s:
        return 0.0
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0


def _read_git_head_fast(repo_root: str) -> tuple[bool, str, str]:
    """Pure-Python (<0.1 ms) Git branch & short HEAD SHA reader (handles dirs & worktrees)."""
    git_top = ace_common.find_git_root_fast(repo_root)
    if not git_top:
        return False, "", ""
    dot_git = Path(git_top) / ".git"
    git_dir = dot_git
    try:
        if dot_git.is_file():
            raw = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if raw.lower().startswith("gitdir:"):
                gd = raw.split(":", 1)[1].strip()
                git_dir = (Path(git_top) / gd).resolve() if not os.path.isabs(gd) else Path(gd)
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return True, "", ""
        head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
        if head_txt.startswith("ref:"):
            ref_name = head_txt.split(":", 1)[1].strip()
            branch = ref_name.split("refs/heads/", 1)[1] if ref_name.startswith("refs/heads/") else ref_name
            ref_path = git_dir / ref_name
            sha = ""
            if ref_path.is_file():
                sha = ref_path.read_text(encoding="utf-8", errors="replace").strip()
            else:
                # Check commondir for worktrees & packed-refs
                search_dirs = [git_dir]
                cd_file = git_dir / "commondir"
                if cd_file.is_file():
                    cd_rel = cd_file.read_text(encoding="utf-8", errors="replace").strip()
                    common_dir = (git_dir / cd_rel).resolve()
                    search_dirs.append(common_dir)
                    common_ref = common_dir / ref_name
                    if common_ref.is_file():
                        sha = common_ref.read_text(encoding="utf-8", errors="replace").strip()
                if not sha:
                    for sd in search_dirs:
                        pr = sd / "packed-refs"
                        if pr.is_file():
                            for ln in pr.read_text(encoding="utf-8", errors="replace").splitlines():
                                if ln.startswith("#") or ln.startswith("^") or not ln.strip():
                                    continue
                                parts = ln.split()
                                if len(parts) >= 2 and parts[1] == ref_name:
                                    sha = parts[0]
                                    break
                        if sha:
                            break
            return True, branch, sha[:12]
        return True, "DETACHED", head_txt[:12]
    except OSError:
        return True, "", ""


def _read_git_status_short(repo_root: str, limit: int = 25) -> tuple[list[str], str]:
    """Return (status_lines, diff_stat_summary) when repo_root is inside a Git repo."""
    git_top = ace_common.find_git_root_fast(repo_root)
    if not git_top:
        return [], ""
    cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    status_lines: list[str] = []
    diff_stat = ""
    try:
        p = subprocess.run(
            ["git", "-C", git_top, "status", "--short"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.5,
            creationflags=cflags,
        )
        if p.returncode == 0:
            for ln in p.stdout.splitlines():
                s = ln.rstrip()
                if s:
                    status_lines.append(s)
                    if len(status_lines) >= limit:
                        break
    except Exception:
        pass
    if status_lines:
        try:
            p2 = subprocess.run(
                ["git", "-C", git_top, "diff", "--stat"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2.5,
                creationflags=cflags,
            )
            if p2.returncode == 0 and p2.stdout.strip():
                last_lines = [ln.strip() for ln in p2.stdout.strip().splitlines() if ln.strip()]
                diff_stat = last_lines[-1] if last_lines else ""
        except Exception:
            pass
    return status_lines, diff_stat


def _load_mutations_map(con: sqlite3.Connection) -> dict[str, int]:
    try:
        rows = con.execute("SELECT norm_path, mutated_at_ns FROM file_mutations").fetchall()
        return {str(r[0]): int(r[1]) for r in rows}
    except sqlite3.OperationalError:
        return {}


def _ensure_handoffs_table(con: sqlite3.Connection) -> None:
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS handoffs (
            handoff_id TEXT PRIMARY KEY,
            root_cid TEXT NOT NULL,
            created_at REAL NOT NULL,
            summary_md TEXT NOT NULL,
            stats_json TEXT NOT NULL DEFAULT '{}'
        )
        """
    )
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS handoff_capsules (
            handoff_id TEXT PRIMARY KEY,
            schema_ver TEXT NOT NULL,
            root_cid TEXT NOT NULL,
            repo_id TEXT NOT NULL DEFAULT '',
            repo_root TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            summary_md TEXT NOT NULL,
            full_md TEXT NOT NULL DEFAULT '',
            artifact_path TEXT NOT NULL DEFAULT '',
            manifest_json TEXT NOT NULL,
            stats_json TEXT NOT NULL DEFAULT '{}'
        )
        """
    )
    cols = {r[1] for r in con.execute("PRAGMA table_info(handoff_capsules)").fetchall()}
    if "full_md" not in cols:
        con.execute("ALTER TABLE handoff_capsules ADD COLUMN full_md TEXT NOT NULL DEFAULT ''")
    if "artifact_path" not in cols:
        con.execute("ALTER TABLE handoff_capsules ADD COLUMN artifact_path TEXT NOT NULL DEFAULT ''")


def _atomic_write_text(dest: Path, text: str) -> None:
    """Write UTF-8 text (zero BOM) atomically via same-dir temp file + fsync + os.replace()."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    data = text.encode("utf-8", errors="replace")
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(dest.parent),
            prefix=f".{dest.name}.",
            suffix=".pcsc_tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, str(dest))
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# -------------------- PCSC v2 Compact Contract Card Renderer --------------------
_KEY_METHOD_HINTS = (
    "clean", "free", "destroy", "bind", "renderpass", "recreate", "create", "init",
    "reset", "compile", "cache", "present", "handle", "instance", "framebuffer",
    "parse", "uniform", "attribute", "depth", "extent", "allbuffers", "frameops",
    "getid", "builder", "shader", "map",
)


def _compact_mods(mods_list: list[str]) -> str:
    vis = "~"
    flags: list[str] = []
    for m in mods_list:
        if m == "public":
            vis = "+"
        elif m == "private":
            vis = "-"
        elif m == "protected":
            vis = "#"
        elif m == "static":
            flags.append("S")
        elif m == "final":
            flags.append("F")
        elif m == "volatile":
            flags.append("V")
        elif m == "abstract":
            flags.append("A")
        elif m == "synchronized":
            flags.append("Y")
        elif m == "native":
            flags.append("N")
    return vis + "".join(flags)


def _short_type(t: str, outer_cls: str = "") -> str:
    s = re.sub(r"\b(?:java\.(?:lang|util|nio(?:\.file)?)|org\.lwjgl\.vulkan|it\.unimi\.dsi\.fastutil\.\w+)\.", "", str(t or ""))
    if outer_cls:
        s = s.replace(f"{outer_cls}.", "")
    s = s.replace("Long2ReferenceOpenHashMap", "L2RefMap").replace("Long2LongOpenHashMap", "L2LMap")
    s = s.replace("Object2LongMap", "O2LMap").replace("ObjectArrayList", "ObjList")
    s = s.replace("VkVertexInputAttributeDescription.Buffer", "VkVtxAttrDesc.Buf")
    s = s.replace("VkVertexInputBindingDescription.Buffer", "VkVtxBindDesc.Buf")
    return re.sub(r"\s+", " ", s).strip()


def _method_priority(m: dict[str, Any]) -> tuple[int, int, int, int]:
    nm = str(m.get("name") or "").lower()
    mods = m.get("modifiers") or []
    is_pub_prot_or_stat = ("public" in mods or "protected" in mods or "static" in mods)
    vis_rank = 0 if is_pub_prot_or_stat else 1
    span = int(m.get("end_line") or 0) - int(m.get("start_line") or 0) + 1
    short_priv = 1 if (vis_rank == 1 and span <= 4) else 0
    if any(k in nm for k in _KEY_METHOD_HINTS):
        return (0, vis_rank, short_priv, int(m.get("start_line") or 0))
    if m.get("kind") == "ctor" or m.get("return_type") == "<init>" or "static" in mods:
        return (1, vis_rank, short_priv, int(m.get("start_line") or 0))
    if is_pub_prot_or_stat:
        return (2, vis_rank, short_priv, int(m.get("start_line") or 0))
    return (3, vis_rank, short_priv, int(m.get("start_line") or 0))


def _render_pcsc_v2_card(
    contract: dict[str, Any],
    clinit_by_class: dict[str, bool],
    card_byte_budget: int = 980,
    strict_cap: bool = True,
) -> str:
    """Render deterministic 0-LLM-token compact AST Contract Card.

    When `strict_cap=True`, guarantees `_utf8_len(card) <= card_byte_budget` strictly (ZERO m_floor overflow!).
    """
    rel = contract.get("rel_path") or ""
    bn = os.path.basename(rel)
    lines_cnt = int(contract.get("total_lines") or 0)
    pkg = contract.get("package") or ""
    lang = contract.get("lang") or "text"

    if lang != "java":
        card_raw = ace_contracts.format_contract_card(contract, level=1)
        if strict_cap and _utf8_len(card_raw) > card_byte_budget:
            card_raw = ace_contracts.format_contract_card(contract, level=2)
        if strict_cap and _utf8_len(card_raw) > card_byte_budget:
            card_raw = ace_common._truncate_utf8_head(card_raw, max(64, card_byte_budget - 4), prefer_newline=True) + "\n..."
        return card_raw

    classes = contract.get("classes") or []
    outer_types = [c for c in classes if not c.get("is_nested")]
    outer_name = outer_types[0]["name"] if outer_types else ""
    outer_field_names = {f["name"] for ot in outer_types for f in (ot.get("fields") or [])}
    inner_pub = [c for c in classes if c.get("is_nested") and "private" not in (c.get("modifiers") or [])]
    inner_priv = [c for c in classes if c.get("is_nested") and "private" in (c.get("modifiers") or [])]
    ordered_types = outer_types + inner_pub + inner_priv

    hdr = f"### `{bn}` (`{pkg}`, {lines_cnt}L)" if pkg else f"### `{bn}` ({lines_cnt}L)"
    out: list[str] = [hdr]
    used = _utf8_len(hdr)

    key_inners = [
        t for t in inner_pub
        if (t.get("implements") or t["name"] in ("Builder", "AttachmentInfo", "VertexInputDescription", "SPIRV"))
    ]
    inner_reserve = min(
        int(card_byte_budget * 0.36),
        sum(min(300, 75 + len(t.get("methods") or []) * 22 + len(t.get("fields") or []) * 12) for t in key_inners[:2]),
    )

    for t in ordered_types:
        mods = t.get("modifiers") or []
        mods_s = _compact_mods(mods)
        super_s = (t.get("extends") or [""])[0]
        ifaces = t.get("implements") or []
        ext_s = f" ext {_short_type(super_s, outer_name)}" if super_s else ""
        impl_s = f" impl {','.join(_short_type(i, outer_name) for i in ifaces)}" if ifaces else ""
        mb = t.get("mixin_badge") or ""
        mx_s = " [MIXIN:UNREG!]" if "UNREGISTERED" in mb else (" [MIXIN:REG]" if "REGISTERED" in mb else "")

        haz_details = t.get("clinit_details") or []
        super_unsafe = bool(super_s and clinit_by_class.get(super_s.split("<")[0].strip(), False))
        field_unsafe_types = sorted({
            str(f.get("type") or "").split("<")[0].strip()
            for f in (t.get("fields") or [])
            if clinit_by_class.get(str(f.get("type") or "").split("<")[0].strip(), False)
            and str(f.get("type") or "").split("<")[0].strip() != t["name"]
        })
        if haz_details:
            haz_desc = ";".join(f"L{h['line']}:{h['field']}={h['expr'][:32]}" for h in haz_details[:2])
            cl_tag = f"CLINIT:UNSAFE({haz_desc})"
        elif super_unsafe:
            cl_tag = f"CLINIT:UNSAFE(super {super_s})"
        else:
            note_dep = f";ref:{','.join(field_unsafe_types[:2])}" if field_unsafe_types else ""
            cl_tag = f"CLINIT:SAFE{note_dep}"

        is_key_inner = (not t.get("is_nested")) or (t in key_inners)
        prefix = "  in " if t.get("is_nested") else ""
        sha_tag = str(t.get("body_sha256") or "")[:16] or str(t.get("body_sha1") or "")[:6]
        tline = (
            f"{prefix}{mods_s} {t['kind']} `{t['qualname']}`{ext_s}{impl_s}{mx_s}"
            f"[L{t['start_line']}-{t['end_line']}:{sha_tag}] {cl_tag}"
        )
        if strict_cap and used + _utf8_len(tline) + 1 > card_byte_budget:
            break
        if not is_key_inner:
            if used + _utf8_len(tline) + 8 <= card_byte_budget:
                out.append(tline)
                used += _utf8_len(tline) + 1
            continue

        out.append(tline)
        used += _utf8_len(tline) + 1

        type_cap = (card_byte_budget - inner_reserve) if (not t.get("is_nested") and key_inners) else card_byte_budget
        rem_for_type = max(80, type_cap - used) if not strict_cap else max(0, type_cap - used)

        flds = t.get("fields") or []
        if flds and (not strict_cap or rem_for_type >= 32):
            stat_consts = [
                f for f in flds
                if "static" in (f.get("modifiers") or []) and "final" in (f.get("modifiers") or [])
                and f.get("type") in ("int", "long") and not f.get("clinit_hazard")
            ]
            if t.get("is_nested") and len(stat_consts) >= 4 and len(stat_consts) == len(flds):
                f_ln = f"  F: L{stat_consts[0]['line']}-{stat_consts[-1]['line']}:{len(stat_consts)} consts"
                if not strict_cap or used + _utf8_len(f_ln) + 1 <= card_byte_budget:
                    out.append(f_ln)
                    used += _utf8_len(f_ln) + 1
            else:
                f_ratio = 0.62 if (not t.get("is_nested") and t.get("methods")) else (0.30 if t.get("methods") else 0.90)
                f_budget = min(rem_for_type, max(64, int(rem_for_type * f_ratio))) if strict_cap else max(120, int(rem_for_type * f_ratio))

                def _f_prio(fl: dict[str, Any]) -> tuple[int, int]:
                    fm_l = fl.get("modifiers") or []
                    if fl.get("clinit_hazard"):
                        return (0, int(fl.get("line") or 0))
                    if "static" in fm_l:
                        return (1, int(fl.get("line") or 0))
                    if "public" in fm_l or "protected" in fm_l:
                        return (2, int(fl.get("line") or 0))
                    return (3, int(fl.get("line") or 0))

                f_chosen: list[tuple[int, str]] = []
                f_used = 5
                omitted_f = 0
                for f in sorted(flds, key=_f_prio):
                    if t.get("is_nested") and t["name"] == "Builder" and f["name"] in outer_field_names and not f.get("clinit_hazard"):
                        omitted_f += 1
                        continue
                    fmods = f.get("modifiers") or []
                    fm = _compact_mods(fmods)
                    ft = _short_type(f.get("type") or "", outer_name)
                    finit = str(f.get("const_val") or f.get("init") or "")
                    show_init = bool(finit) and (
                        bool(f.get("const_val"))
                        or (
                            (not f.get("clinit_hazard"))
                            and ("static" in fmods and "final" in fmods and len(finit) <= 10 and "new " not in finit)
                        )
                    )
                    init_s = f"={finit[:22]}" if show_init else ""
                    bit = f"{f['line']}:{fm} {ft} {f['name']}{init_s}"
                    allow_unbounded = (not strict_cap) and ((not t.get("is_nested")) or f.get("clinit_hazard"))
                    if allow_unbounded or (f_used + _utf8_len(bit) + 8 <= f_budget):
                        f_chosen.append((int(f.get("line") or 0), bit))
                        f_used += _utf8_len(bit) + 1
                    else:
                        omitted_f += 1
                if f_chosen:
                    f_chosen.sort(key=lambda x: x[0])
                    f_bits = [b for _, b in f_chosen]
                    if omitted_f:
                        f_bits.append(f"+{omitted_f}f")
                    f_ln = "  F: " + ";".join(f_bits)
                    if not strict_cap or used + _utf8_len(f_ln) + 1 <= card_byte_budget:
                        out.append(f_ln)
                        used += _utf8_len(f_ln) + 1

        mths = t.get("methods") or []
        if mths:
            eff_methods = [
                m for m in mths
                if not (
                    t.get("is_nested")
                    and t["name"] == "Builder"
                    and m.get("kind") != "ctor"
                    and (int(m["end_line"]) - int(m["start_line"]) + 1) <= 5
                    and str(m.get("return_type") or "").endswith("Builder")
                )
                and not (
                    m.get("kind") != "ctor"
                    and (int(m["end_line"]) - int(m["start_line"]) + 1) <= 3
                    and (m["name"].startswith("get") or m["name"].startswith("is") or m["name"].startswith("set"))
                    and not any(k in m["name"].lower() for k in _KEY_METHOD_HINTS)
                )
            ]
            if t.get("is_nested") and t["name"] == "Builder" and len(eff_methods) < 5:
                continue
            skipped_trivial = len(mths) - len(eff_methods)
            if strict_cap:
                m_budget = max(0, min(type_cap, card_byte_budget) - used - 2)
            else:
                if t.get("is_nested") and t["name"] == "Builder" and len(eff_methods) >= 6:
                    m_floor = 420
                elif not t.get("is_nested"):
                    m_floor = 370 if len(eff_methods) >= 12 else 220
                else:
                    m_floor = 110
                m_budget = max(m_floor, type_cap - used)
            if m_budget < 24:
                continue
            ranked = sorted(eff_methods, key=_method_priority)
            chosen: list[tuple[int, str]] = []
            m_used = 5
            omitted_m = skipped_trivial
            name_counts = collections.Counter(m["name"] for m in eff_methods)
            for m in ranked:
                mm = _compact_mods(m.get("modifiers") or [])
                ret_raw = str(m.get("return_type") or "")
                ret_s = "" if (m.get("kind") == "ctor" or ret_raw in ("<init>", "void", "")) else f"{_short_type(ret_raw, outer_name)} "
                raw_p = str(m.get("params") or "()")
                if raw_p != "()" and (name_counts[m["name"]] > 1 or len(raw_p) <= 14):
                    inner = raw_p[1:-1].strip()
                    ptypes = []
                    for pi in inner.split(","):
                        toks = pi.strip().split()
                        pt = _short_type(" ".join(toks[:-1]) if len(toks) >= 2 else pi.strip(), outer_name)
                        ptypes.append(pt[:14] + ".." if len(pt) > 16 else pt)
                    comp_p = "(" + ",".join(ptypes[:2]) + (",.." if len(ptypes) > 2 else "") + ")"
                elif raw_p == "()":
                    comp_p = "()"
                else:
                    comp_p = "(..)"
                guards_m = m.get("guards") or []
                g_tag = ""
                if guards_m:
                    g_bits = [f"L{g.get('line')}:{str(g.get('cond') or '')[:22]}->{g.get('action')}" for g in guards_m[:2]]
                    g_tag = f"[g:{';'.join(g_bits)}]"
                bit = f"{m['start_line']}-{m['end_line']}:{mm} {ret_s}{m['name']}{comp_p}{g_tag}"
                if g_tag and m_used + _utf8_len(bit) + 8 > m_budget:
                    bit = f"{m['start_line']}-{m['end_line']}:{mm} {ret_s}{m['name']}{comp_p}"
                if m_used + _utf8_len(bit) + 8 <= m_budget:
                    chosen.append((int(m["start_line"]), bit))
                    m_used += _utf8_len(bit) + 1
                else:
                    omitted_m += 1
            if chosen:
                chosen.sort(key=lambda x: x[0])
                m_bits = [b for _, b in chosen]
                if omitted_m:
                    m_bits.append(f"+{omitted_m}m")
                m_ln = "  M: " + ";".join(m_bits)
                if not strict_cap or used + _utf8_len(m_ln) + 1 <= card_byte_budget:
                    out.append(m_ln)
                    used += _utf8_len(m_ln) + 1

    res_txt = "\n".join(out)
    if strict_cap and _utf8_len(res_txt) > card_byte_budget:
        res_txt = ace_common._truncate_utf8_head(res_txt, max(48, card_byte_budget - 4), prefer_newline=True) + "\n..."
    return res_txt


def _symbol_line_and_sha1_graph(
    abs_path: str,
    symbol_name: str,
    repo_root: str = "",
    rel_path: str = "",
    graph_synced: set[str] | None = None,
    expected_sha1: str = "",
) -> tuple[int, str, bool]:
    """Query ACE Graph v2 first (handles JSON keys, GLSL functions, Tree-sitter symbols, etc.)."""
    q = (symbol_name or "").strip()
    if not q or not abs_path or not os.path.isfile(abs_path):
        return 0, "", False
    try:
        import ace_graph

        eng = ace_graph._get_engine()
        eff_repo = (repo_root or "").strip()
        if not eff_repo:
            eff_repo = ace_common.find_git_root_fast(abs_path) or os.path.dirname(abs_path)
        rr_norm = ace_common.norm_path_key(eff_repo)
        ap_norm = ace_common.norm_path_key(abs_path)
        if ap_norm != rr_norm and not ap_norm.startswith(rr_norm + os.sep):
            eff_repo = ace_common.find_git_root_fast(abs_path) or os.path.dirname(abs_path)
            eff_rel = _rel_display_path(abs_path, eff_repo).replace("\\", "/").lstrip("./")
        else:
            eff_rel = (rel_path or _rel_display_path(abs_path, eff_repo)).replace("\\", "/").lstrip("./")
            if eff_rel.startswith(".."):
                eff_rel = _rel_display_path(abs_path, eff_repo).replace("\\", "/").lstrip("./")

        if graph_synced is None or ap_norm not in graph_synced:
            eng.sync(eff_repo, focus_paths=[abs_path])
            if graph_synced is not None:
                graph_synced.add(ap_norm)

        nodes = eng.query_nodes(eff_repo, target=q, path_prefix=eff_rel, limit=25)
        if not nodes:
            return 0, "", False

        ql = q.lower()
        rel_low = eff_rel.lower()
        exact_file = [
            nd for nd in nodes
            if str(nd.get("file") or "").replace("\\", "/").lstrip("./").lower() == rel_low
        ]
        cand_nodes = exact_file if exact_file else [
            nd for nd in nodes
            if str(nd.get("file") or "").replace("\\", "/").lstrip("./").lower().endswith("/" + rel_low)
        ]
        strict: list[dict[str, Any]] = []
        for nd in cand_nodes:
            qn = str(nd.get("qualname") or "").lower()
            nm = str(nd.get("name") or "").lower()
            if qn == ql or nm == ql or qn.endswith("." + ql) or qn.endswith("::" + ql):
                strict.append(nd)
        if not strict:
            return 0, "", False

        # Prefer exact SHA-1 match when verifying overloaded symbols, else exact qualname first
        if expected_sha1:
            for nd in strict:
                if str(nd.get("body_sha1") or "").strip() == expected_sha1:
                    return int(nd.get("start_line") or 0), expected_sha1, True

        strict.sort(
            key=lambda nd: (
                0 if str(nd.get("qualname") or "").lower() == ql else 1,
                int(nd.get("start_line") or 0),
            )
        )
        hit = strict[0]
        sha = str(hit.get("body_sha1") or "").strip()
        sl = int(hit.get("start_line") or 0)
        if sha:
            return sl, sha, True
    except Exception:
        pass
    return 0, "", False


def _symbol_line_and_sha1_outliner(
    abs_path: str,
    symbol_name: str,
    outline_cache: dict[str, tuple[Any, str] | None],
) -> tuple[int, str, bool]:
    """Fallback symbol resolution via ace_outliner (used only if ace_graph cannot resolve or is unavailable)."""
    q = (symbol_name or "").strip()
    if not q or not abs_path or not os.path.isfile(abs_path):
        return 0, "", False
    if abs_path not in outline_cache:
        try:
            outline_cache[abs_path] = ace_outliner.outline_file(abs_path)
        except Exception:
            outline_cache[abs_path] = None
    cached = outline_cache[abs_path]
    if cached is None:
        return 0, "", False
    res, text = cached
    matches = ace_outliner.find_symbols(res, q)
    if not matches:
        return 0, "", False
    ql = q.lower()
    strict = [
        s for s in matches
        if s.qualname.lower() == ql
        or s.name.lower() == ql
        or s.qualname.lower().endswith("." + ql)
        or s.qualname.lower().endswith("::" + ql)
    ]
    if not strict:
        return 0, "", False
    sym = strict[0]
    lines = text.splitlines()
    start_idx = max(0, sym.start_line - 1)
    end_idx = min(len(lines), max(sym.end_line, sym.start_line))
    body = "\n".join(lines[start_idx:end_idx])
    return int(sym.start_line), ace_common.sha1_text_normalized(body), True


def _symbol_line_and_sha1(
    abs_path: str,
    symbol_name: str,
    outline_cache: dict[str, tuple[Any, str] | None],
    *,
    repo_root: str = "",
    rel_path: str = "",
    graph_synced: set[str] | None = None,
    expected_sha1: str = "",
) -> tuple[int, str, bool]:
    """Return (start_line, body_sha1, found) using Graph v2 first, falling back to ace_outliner."""
    gln, gsha, gfound = _symbol_line_and_sha1_graph(
        abs_path,
        symbol_name,
        repo_root=repo_root,
        rel_path=rel_path,
        graph_synced=graph_synced,
        expected_sha1=expected_sha1,
    )
    if gfound:
        if not expected_sha1 or gsha == expected_sha1:
            return gln, gsha, True
        # When verifying a legacy outliner-hashed anchor (e.g. decorator boundary diff),
        # check outliner only to see if it still matches expected_sha1; otherwise preserve Graph v2's found=True!
        oln, osha, ofound = _symbol_line_and_sha1_outliner(abs_path, symbol_name, outline_cache)
        if ofound and osha == expected_sha1:
            return oln, osha, True
        return gln, gsha, True
    return _symbol_line_and_sha1_outliner(abs_path, symbol_name, outline_cache)


def _rel_display_path(abs_path: str, repo_root: str) -> str:
    if repo_root:
        try:
            rel = os.path.relpath(abs_path, repo_root).replace("\\", "/")
            if not rel.startswith(".."):
                return rel
        except ValueError:
            pass
    return abs_path.replace("\\", "/")


def _acquire_hot_contract_cache(
    repo_root: str | Path,
    contracts_db_path: str | Path | None = None,
) -> tuple[ace_contracts.ContractCache | None, bool]:
    """Acquire thread-safe ContractCache via ace_contracts.get_hot_contract_cache() (Fixes B2)."""
    if contracts_db_path is not None:
        try:
            return ace_contracts.ContractCache(repo_root, db_path=contracts_db_path), True
        except Exception:
            return None, False
    fn = getattr(ace_contracts, "get_hot_contract_cache", None)
    if callable(fn):
        try:
            return fn(repo_root)
        except Exception:
            return None, False
    if ace_common.is_ephemeral_repo_path(repo_root):
        try:
            return ace_contracts.ContractCache(repo_root), True
        except Exception:
            return None, False
    try:
        cc = ace_common.get_hot_repo_registry().get_or_create(
            repo_root,
            ace_common.SLOT_CONTRACT_CACHE,
            lambda: ace_contracts.ContractCache(repo_root),
        )
        return cc, False
    except Exception:
        return None, False


def _read_lines_for_hash(abs_path: str, lines_cache: dict[str, list[str] | None]) -> list[str] | None:
    if abs_path in lines_cache:
        return lines_cache[abs_path]
    try:
        raw = Path(abs_path).read_bytes()
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        lines_cache[abs_path] = lines
        return lines
    except OSError:
        lines_cache[abs_path] = None
        return None


def _body_sha256_for_span(
    abs_path: str,
    start_line: int,
    end_line: int,
    lines_cache: dict[str, list[str] | None],
) -> str:
    """Return full 64-hex normalized SHA-256 of lines [start_line..end_line] (1-based inclusive)."""
    if not abs_path or start_line <= 0:
        return ""
    lines = _read_lines_for_hash(abs_path, lines_cache)
    if not lines:
        return ""
    s_idx = max(0, int(start_line) - 1)
    e_idx = min(len(lines), max(int(end_line or start_line), int(start_line)))
    if s_idx >= len(lines) or e_idx <= s_idx:
        return ""
    body = "\n".join(lines[s_idx:e_idx])
    return ace_common.sha256_text_normalized(body, full=True)


def _sha256_matches(recorded: str, current_full: str) -> bool:
    rec = (recorded or "").strip().lower()
    cur = (current_full or "").strip().lower()
    if not rec or not cur:
        return False
    if rec == cur:
        return True
    if len(rec) == 16 and cur.startswith(rec):
        return True
    if len(cur) == 16 and rec.startswith(cur):
        return True
    return False


def _symbol_line_and_hashes_outliner(
    abs_path: str,
    symbol_name: str,
    outline_cache: dict[str, tuple[Any, str] | None],
) -> tuple[int, int, str, str, bool]:
    """Return (start_line, end_line, body_sha1, body_sha256_full, found) via ace_outliner."""
    q = (symbol_name or "").strip()
    if not q or not abs_path or not os.path.isfile(abs_path):
        return 0, 0, "", "", False
    if abs_path not in outline_cache:
        try:
            outline_cache[abs_path] = ace_outliner.outline_file(abs_path)
        except Exception:
            outline_cache[abs_path] = None
    cached = outline_cache[abs_path]
    if cached is None:
        return 0, 0, "", "", False
    res, text = cached
    matches = ace_outliner.find_symbols(res, q)
    if not matches:
        return 0, 0, "", "", False
    ql = q.lower()
    strict = [
        s for s in matches
        if s.qualname.lower() == ql
        or s.name.lower() == ql
        or s.qualname.lower().endswith("." + ql)
        or s.qualname.lower().endswith("::" + ql)
    ]
    if not strict:
        return 0, 0, "", "", False
    sym = strict[0]
    lines = text.splitlines()
    start_idx = max(0, sym.start_line - 1)
    end_idx = min(len(lines), max(sym.end_line, sym.start_line))
    body = "\n".join(lines[start_idx:end_idx])
    return (
        int(sym.start_line),
        int(max(sym.end_line, sym.start_line)),
        ace_common.sha1_text_normalized(body),
        ace_common.sha256_text_normalized(body, full=True),
        True,
    )


def _symbol_line_and_hashes(
    abs_path: str,
    symbol_name: str,
    outline_cache: dict[str, tuple[Any, str] | None],
    lines_cache: dict[str, list[str] | None],
    *,
    repo_root: str = "",
    rel_path: str = "",
    graph_synced: set[str] | None = None,
    expected_sha256: str = "",
    expected_sha1: str = "",
) -> tuple[int, int, str, str, bool]:
    """Return (start_line, end_line, body_sha1, body_sha256_full, found) across Contract/Graph/Outliner."""
    q = (symbol_name or "").strip()
    if not q or not abs_path or not os.path.isfile(abs_path):
        return 0, 0, "", "", False

    # 1. Try ace_contracts directly for exact AST span (matches pack_handoff contract promotion!)
    if Path(abs_path).suffix.lower() in ace_contracts.EXT_TO_LANG:
        try:
            cd = ace_contracts.extract_contract(abs_path, repo_root or None)
            q_low = q.lower()
            candidates: list[tuple[int, int, str, str]] = []
            for cls in cd.get("classes") or []:
                if cls["name"].lower() == q_low or cls["qualname"].lower() == q_low:
                    sl, el = int(cls["start_line"]), int(cls["end_line"])
                    b256 = _body_sha256_for_span(abs_path, sl, el, lines_cache) or str(cls.get("body_sha256") or "")
                    candidates.append((sl, el, str(cls.get("body_sha1") or ""), b256))
                for m in cls.get("methods") or []:
                    if m["name"].lower() == q_low or m["qualname"].lower() == q_low or m["qualname"].lower().endswith("." + q_low):
                        sl, el = int(m["start_line"]), int(m["end_line"])
                        b256 = _body_sha256_for_span(abs_path, sl, el, lines_cache) or str(m.get("body_sha256") or "")
                        candidates.append((sl, el, str(m.get("body_sha1") or ""), b256))
            for fn_k in ("functions", "glsl_functions"):
                for fn in cd.get(fn_k) or []:
                    fn_qn = str(fn.get("qualname") or fn.get("name") or "")
                    fn_nm = str(fn.get("name") or "")
                    if fn_nm.lower() == q_low or fn_qn.lower() == q_low or fn_qn.lower().endswith("." + q_low):
                        sl, el = int(fn["start_line"]), int(fn["end_line"])
                        b256 = _body_sha256_for_span(abs_path, sl, el, lines_cache) or str(fn.get("body_sha256") or "")
                        candidates.append((sl, el, str(fn.get("body_sha1") or ""), b256))
            if candidates:
                if expected_sha256:
                    for sl, el, b1, b256 in candidates:
                        if _sha256_matches(expected_sha256, b256):
                            return sl, el, b1, b256, True
                if expected_sha1:
                    for sl, el, b1, b256 in candidates:
                        if b1 and b1 == expected_sha1:
                            return sl, el, b1, b256, True
                sl0, el0, b10, b2560 = candidates[0]
                if not expected_sha256 and not expected_sha1:
                    return sl0, el0, b10, b2560, True
                # Check outliner before concluding body changed (handles decorator span diffs cleanly)
                osl, oel, ob1, ob256, ofound = _symbol_line_and_hashes_outliner(abs_path, q, outline_cache)
                if ofound and ((expected_sha256 and _sha256_matches(expected_sha256, ob256)) or (expected_sha1 and ob1 == expected_sha1)):
                    return osl, oel, ob1, ob256, True
                return sl0, el0, b10, b2560, True
        except Exception:
            pass

    # 2. Try ace_outliner (exact start/end lines -> exact SHA-256 + SHA-1)
    osl, oel, ob1, ob256, ofound = _symbol_line_and_hashes_outliner(abs_path, q, outline_cache)
    if ofound:
        if (not expected_sha256 and not expected_sha1) or (
            expected_sha256 and _sha256_matches(expected_sha256, ob256)
        ) or (expected_sha1 and ob1 == expected_sha1):
            return osl, oel, ob1, ob256, True

    # 3. Fallback to ace_graph (handles JSON keys, custom nodes, etc.)
    gln, gsha1, gfound = _symbol_line_and_sha1_graph(
        abs_path,
        q,
        repo_root=repo_root,
        rel_path=rel_path,
        graph_synced=graph_synced,
        expected_sha1=expected_sha1,
    )
    if gfound:
        g256 = _body_sha256_for_span(abs_path, gln, gln, lines_cache) if gln else ""
        return gln, gln, gsha1, g256, True
    if ofound:
        return osl, oel, ob1, ob256, True
    return 0, 0, "", "", False


def _verify_anchor_list(
    anchors: list[dict[str, Any]],
    repo_root: str,
    mutations: dict[str, int] | None = None,
    recorded_at_ns: int = 0,
) -> dict[str, Any]:
    """Pre-flight verify every anchor (<15 ms on unchanged files) using body_sha256 first with body_sha1 fallback."""
    t0 = time.perf_counter()
    mut_map = mutations or {}
    outline_cache: dict[str, tuple[Any, str] | None] = {}
    lines_cache: dict[str, list[str] | None] = {}
    graph_synced: set[str] = set()
    fresh = stale = missing = unknown = 0
    results: list[dict[str, Any]] = []

    for anc in anchors:
        p_raw = str(anc.get("abs_path") or anc.get("path") or anc.get("p") or "").strip()
        if not p_raw:
            continue
        abs_p = p_raw if os.path.isabs(p_raw) else (os.path.abspath(os.path.join(repo_root, p_raw)) if repo_root else os.path.abspath(p_raw))
        norm_p = ace_common.norm_path_key(abs_p)
        sym = str(anc.get("symbol") or anc.get("s") or "").strip()
        rec_sha256 = str(anc.get("body_sha256") or anc.get("sha256") or "").strip().lower()
        rec_sha1 = str(anc.get("body_sha1") or anc.get("sha1") or "").strip().lower()
        rec_mtime = int(anc.get("mtime_ns") if anc.get("mtime_ns") is not None else (anc.get("m") or 0))
        rec_size = int(anc.get("size") if anc.get("size") is not None else (anc.get("sz") if anc.get("sz") is not None else -1))
        rec_line = int(anc.get("line") if anc.get("line") is not None else (anc.get("l") or 0))
        disp_p = str(anc.get("path") or anc.get("p") or _rel_display_path(abs_p, repo_root))
        hash_alg = "sha256" if rec_sha256 else ("sha1" if rec_sha1 else "stat")

        try:
            st = os.stat(abs_p)
        except OSError:
            missing += 1
            anc["status"] = "MISSING"
            anc["reason"] = "file_missing"
            results.append({"path": disp_p, "symbol": sym, "line": rec_line, "status": "MISSING", "reason": "file_missing", "hash_alg": hash_alg})
            continue

        if anc.get("symbol_missing"):
            stale += 1
            anc["status"] = "STALE"
            anc["reason"] = "symbol_missing"
            results.append({"path": disp_p, "symbol": sym, "line": rec_line, "status": "STALE", "reason": "symbol_missing", "hash_alg": hash_alg})
            continue

        file_changed = False
        if rec_mtime > 0 and rec_size >= 0:
            if st.st_mtime_ns != rec_mtime or st.st_size != rec_size:
                file_changed = True
            elif recorded_at_ns > 0 and mut_map.get(norm_p, 0) > recorded_at_ns:
                file_changed = True
        elif sym and (rec_sha256 or rec_sha1):
            # No stat baseline recorded, but symbol hash exists -> verify symbol directly
            file_changed = True
        else:
            # File-only anchor (or symbol without hash) with no stat baseline -> NEVER claim false FRESH!
            unknown += 1
            anc["status"] = "UNKNOWN"
            anc["reason"] = "no_baseline"
            results.append({"path": disp_p, "symbol": sym, "line": rec_line, "status": "UNKNOWN", "reason": "no_baseline", "hash_alg": hash_alg})
            continue

        if not file_changed:
            fresh += 1
            anc["status"] = "FRESH"
            anc["reason"] = ""
            results.append({"path": disp_p, "symbol": sym, "line": rec_line, "status": "FRESH", "reason": "", "hash_alg": hash_alg})
            continue

        if sym and (rec_sha256 or rec_sha1):
            cur_line, _cur_end, cur_sha1, cur_sha256, found = _symbol_line_and_hashes(
                abs_p,
                sym,
                outline_cache,
                lines_cache,
                repo_root=repo_root,
                rel_path=disp_p,
                graph_synced=graph_synced,
                expected_sha256=rec_sha256,
                expected_sha1=rec_sha1,
            )
            matched = False
            if found:
                if rec_sha256:
                    matched = _sha256_matches(rec_sha256, cur_sha256)
                elif rec_sha1:
                    matched = bool(cur_sha1 and cur_sha1.lower() == rec_sha1)
            if matched:
                fresh += 1
                anc["status"] = "FRESH"
                anc["reason"] = ""
                if cur_line:
                    anc["line"] = cur_line
                results.append({"path": disp_p, "symbol": sym, "line": cur_line or rec_line, "status": "FRESH", "reason": "", "hash_alg": hash_alg})
            else:
                stale += 1
                reason = "symbol_missing" if not found else "symbol_body_changed"
                anc["status"] = "STALE"
                anc["reason"] = reason
                results.append({"path": disp_p, "symbol": sym, "line": cur_line or rec_line, "status": "STALE", "reason": reason, "hash_alg": hash_alg})
        else:
            stale += 1
            anc["status"] = "STALE"
            anc["reason"] = "file_modified"
            results.append({"path": disp_p, "symbol": sym, "line": rec_line, "status": "STALE", "reason": "file_modified", "hash_alg": hash_alg})

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "total": fresh + stale + missing + unknown,
        "fresh": fresh,
        "stale": stale,
        "missing": missing,
        "unknown": unknown,
        "elapsed_ms": round(elapsed_ms, 2),
        "results": results,
    }


def _check_mem_files_staleness(files_json: str, mutations: dict[str, int]) -> list[str]:
    stale: list[str] = []
    try:
        items = json.loads(files_json or "[]")
    except Exception:
        return stale
    if not isinstance(items, list):
        return stale
    for it in items:
        if not isinstance(it, dict):
            continue
        p = str(it.get("path") or "")
        np = str(it.get("norm_path") or (ace_common.norm_path_key(p) if p else ""))
        if not np:
            continue
        rec_mtime = int(it["mtime_ns"]) if it.get("mtime_ns") is not None else 0
        rec_size = int(it["size_bytes"]) if it.get("size_bytes") is not None else -1
        rec_ts_ns = int(it["recorded_at_ns"]) if it.get("recorded_at_ns") is not None else 0
        try:
            st = os.stat(p if p else np)
            if st.st_mtime_ns != rec_mtime or st.st_size != rec_size:
                stale.append(os.path.basename(p or np))
                continue
        except OSError:
            stale.append(os.path.basename(p or np) + "(missing)")
            continue
        if mutations.get(np, 0) > rec_ts_ns and rec_ts_ns > 0:
            stale.append(os.path.basename(p or np))
    return stale


def _parse_seen_range(range_str: str) -> tuple[int | None, int | None]:
    m = re.match(r"^\s*L?(\d+)\s*-\s*L?(\d+)?\s*$", str(range_str or ""))
    if not m:
        return None, None
    s = int(m.group(1))
    e = int(m.group(2)) if m.group(2) else s + 60
    return s, e


def _render_pcsc_v2_markdown(
    *,
    ho_id: str,
    root_cid: str,
    source_mode: str,
    repo_root: str,
    repo_id: str,
    git_info: dict[str, Any],
    summary: str,
    telemetry: dict[str, Any] | None,
    anchors: list[dict[str, Any]],
    ver_info: dict[str, Any],
    contracts: dict[str, dict[str, Any]],
    clinit_unsafe: dict[str, bool],
    hotspot_rels: list[str],
    open_tasks: list[str],
    negative_proofs: list[str],
    decisions_and_facts: list[str],
    repo_invariants: list[str],
    modified_symbols: list[str],
    world_model_meta: dict[str, Any] | None,
    runs: list[dict[str, Any]],
    branches: list[dict[str, Any]],
    handles: list[dict[str, Any]],
    artifacts: list[str],
    artifact_path: str,
    max_tokens: int,
    max_bytes: int = MAX_PCSC_INLINE_BYTES,
    admin_section: str = "",
    ultracode_section: str = "",
) -> tuple[str, str, dict[str, Any]]:
    """Assemble PCSC v2.3 Markdown (ZERO duplicate JSON in MD!):
      1. `inline_md`: STRICT HARD <= min(max_bytes, 8,400 B) cutoff (<= 9,200 B brief, 0 `@h:xx` spills!)
      2. `full_capsule_md`: full ~11.8 KB 10-card capsule for atomic `<artifacts_dir>/ACE_HANDOFF_<id>.md`
      3. `manifest`: full structured JSON (with 64-hex `sha256` anchors) persisted ONLY in SQLite `handoff_capsules`!
    """
    inline_cap = min(MAX_PCSC_INLINE_BYTES, max(1_200, int(max_bytes or MAX_PCSC_INLINE_BYTES)))
    if max_tokens and int(max_tokens) > 0:
        tok_b = max(1_800, int(int(max_tokens) * 3.9))
        inline_cap = min(inline_cap, tok_b)
    inline_cap = min(inline_cap, MAX_PCSC_INLINE_BYTES)

    compact_anchors: list[dict[str, Any]] = []
    for a in anchors[:48]:
        item: dict[str, Any] = {
            "p": a["path"],
            "m": int(a.get("mtime_ns") or 0),
            "sz": int(a.get("size") if a.get("size") is not None else -1),
        }
        if a.get("symbol"):
            item["s"] = a["symbol"]
        if a.get("line"):
            item["l"] = int(a["line"])
        if a.get("end_line"):
            item["el"] = int(a["end_line"])
        if a.get("body_sha256"):
            item["sha256"] = a["body_sha256"]
        if a.get("body_sha1"):
            item["sha1"] = a["body_sha1"]
        if a.get("note"):
            item["note"] = a["note"]
        compact_anchors.append(item)

    now_ns = int(time.time_ns())
    symbol_anchored_files = len({a["path"] for a in anchors if a.get("symbol") and (a.get("body_sha256") or a.get("body_sha1"))})
    total_anchor_files = len({a["path"] for a in anchors})
    manifest: dict[str, Any] = {
        "pcsc": PCSC_SCHEMA_VERSION,
        "handoff_id": ho_id,
        "root_cid": root_cid,
        "source": source_mode,
        "repo_root": repo_root,
        "repo_id": repo_id,
        "git_head": git_info.get("head") or "",
        "git_branch": git_info.get("branch") or "",
        "verified_at": round(now_ns / 1e9, 3),
        "verified_at_ns": now_ns,
        "artifact_path": artifact_path,
        "symbol_anchored_files": symbol_anchored_files,
        "total_anchor_files": total_anchor_files,
        "hotspot_card_files": hotspot_rels,
        "anchors": compact_anchors,
        "runs": [{"id": r["run_id"], "rc": r["rc"]} for r in runs[:8]],
        "handles": [{"id": h["handle_id"], "k": h["kind"], "ln": h["line_count"]} for h in handles[:10]],
        "branches": [{"id": b["branch_id"], "st": b["status"]} for b in branches[:6]],
    }
    if world_model_meta:
        manifest["world_model"] = world_model_meta
    if admin_section and admin_section.strip():
        manifest["admin_mode"] = True
    if ultracode_section and ultracode_section.strip():
        manifest["ultracode_mode"] = True

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    git_hdr = (
        f"git={git_info['branch']}@{git_info['head'] or '-'} (dirty={len(git_info.get('status') or [])})"
        if git_info.get("is_git")
        else "git=none"
    )
    wm_badge = ""
    if isinstance(world_model_meta, dict) and world_model_meta.get("found"):
        wm_badge = " | **World**: `FRESH`" if world_model_meta.get("fresh") else " | **World**: `DRIFT`"
    unk_cnt = int(ver_info.get("unknown") or 0)
    unk_part = f", {unk_cnt} UNKNOWN" if unk_cnt else ""
    header_lines = [
        f"# PCSC v{PCSC_SCHEMA_VERSION} Proof-Carrying State Capsule (`{ho_id}`)",
        f"- **Source**: `{source_mode}` | `cid={root_cid}` | `ts={now_iso}` | **{git_hdr}**{wm_badge}",
        f"- **Repo**: `{repo_root or '-'}` (`{repo_id or '-'}`) | **Verify**: `{ver_info['fresh']}/{ver_info['total']} FRESH`, "
        f"`{ver_info['stale']} STALE`, `{ver_info['missing']} MISSING`{unk_part} ({ver_info['elapsed_ms']:.2f} ms; "
        f"{symbol_anchored_files}/{max(1, total_anchor_files)} AST-SHA256-anchored; 0 dup JSON, 0 LLM tok)",
        "- **Stage-2 Rule**: Anchors & contract cards below are SHA-256 verified — do NOT re-read full Stage-1 markdown prose or FRESH files unless editing or auditing an unlisted line range.",
    ]
    if artifact_path:
        header_lines.append(f"- **Full 10-Card Capsule Artifact**: `{artifact_path}`")
    if telemetry:
        ctx = int(telemetry.get("last_prompt_tokens") or 0)
        peak = int(telemetry.get("peak_prompt_tokens") or ctx)
        idle_m = telemetry.get("idle_minutes")
        idle_s = f"{idle_m:.1f}m" if isinstance(idle_m, (int, float)) else "-"
        cold_tag = " [COLD >=50m]" if isinstance(idle_m, (int, float)) and idle_m >= 50.0 else ""
        tier_tag = " [>200k 2x]" if ctx > 200_000 else ""
        header_lines.append(
            f"- **Recovered Session**: model=`{telemetry.get('model') or 'unknown'}` "
            f"turns={telemetry.get('planner_turns', 0)} ctx={ctx:,} (peak={peak:,}){tier_tag} "
            f"idle={idle_s}{cold_tag} | **OOB LLM tokens spent: 0**"
        )
    if summary.strip():
        sum_clean = _redact_secrets(summary.strip())
        if _utf8_len(sum_clean) > 1_200:
            sum_clean = ace_common._truncate_utf8_head(sum_clean, 1_196, prefer_newline=True) + "..."
        header_lines.append(f"- **Summary**: {sum_clean}")

    # Prefix-factored anchors grouped by file
    by_file_anc: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    ordered_files: list[str] = []
    for a in anchors:
        p = a["path"]
        if p not in by_file_anc:
            ordered_files.append(p)
        by_file_anc[p].append(a)

    common_pref = ""
    if len(ordered_files) > 1:
        try:
            cp = os.path.commonpath(ordered_files).replace("\\", "/")
            if cp and cp not in (".", "/") and "/" in cp:
                common_pref = cp.rstrip("/") + "/"
        except ValueError:
            common_pref = ""

    hotspot_set = set(hotspot_rels)
    sec_anchor_lines: list[str] = []
    all_anchor_lines: list[str] = []
    for rel in ordered_files[:28]:
        alist = by_file_anc[rel]
        p0 = alist[0]
        short_rel = rel[len(common_pref):] if (common_pref and rel.startswith(common_pref)) else rel
        tag = f"[{p0.get('status', 'FRESH')}]"
        sym_s = f"::{p0['symbol']}" if p0.get("symbol") else ""
        sl = int(p0.get("line") or 0)
        el = int(p0.get("end_line") or sl)
        sha_disp = str(p0.get("body_sha256") or "")[:16] or str(p0.get("body_sha1") or "")[:6]
        span_s = f"[L{sl}-{el}:{sha_disp}]" if (sl and sha_disp) else (f"[L{sl}-{el}]" if sl else "")
        extra_syms = [
            f"{str(a['symbol']).split('.')[-1]}:L{a.get('line', 0)}-{a.get('end_line', a.get('line', 0))}"
            for a in alist[1:3]
            if a.get("symbol")
        ]
        ext_s = (" +" + ",".join(extra_syms)) if extra_syms else ""
        line_str = f"- {tag} `{short_rel}{sym_s}`{span_s}{ext_s}"
        all_anchor_lines.append(line_str)
        if rel not in hotspot_set:
            sec_anchor_lines.append(line_str)

    pref_note = f" (`@base: {common_pref}`)" if common_pref else ""
    extra_sections: list[tuple[str, list[str]]] = []
    if admin_section and admin_section.strip():
        adm_lines = [ln for ln in admin_section.strip().splitlines() if ln.strip() and not ln.strip().startswith("## ")]
        if adm_lines:
            extra_sections.append(("Admin Mode State", adm_lines))
    if ultracode_section and ultracode_section.strip():
        uc_lines = [ln for ln in ultracode_section.strip().splitlines() if ln.strip() and not ln.strip().startswith("## ")]
        if uc_lines:
            extra_sections.append(("UltraCode Mission State", uc_lines))
    if modified_symbols:
        extra_sections.append((f"MODIFIED SYMBOLS ({len(modified_symbols)})", modified_symbols[:12]))
    if open_tasks:
        extra_sections.append((f"OPEN TASKS ({len(open_tasks)})", [f"- [ ] {_clean_oneline(t, 220)}" for t in open_tasks[:12]]))
    if negative_proofs:
        extra_sections.append((f"UNRESOLVED BLOCKERS & NEGATIVE PROOFS ({len(negative_proofs)})", [f"- [BLOCKER] {_clean_oneline(n, 220)}" for n in negative_proofs[:10]]))
    if repo_invariants:
        extra_sections.append((f"ACTIVE INVARIANTS ({len(repo_invariants)})", repo_invariants[:12]))
    if decisions_and_facts:
        extra_sections.append((f"VERIFIED STATE & DECISIONS ({len(decisions_and_facts)})", decisions_and_facts[:16]))
    if runs:
        extra_sections.append((
            f"EXECUTION CERTIFICATES ({len(runs)})",
            [f"- `{r['run_id']}` rc={r['rc']} {r.get('duration_ms', 0)}ms: `{_clean_oneline(r['cmd'], 100)}`" for r in runs[:8]],
        ))
    if branches:
        extra_sections.append((
            f"BRANCHES ({len(branches)})",
            [f"- `{b['branch_id']}` [{b['status']}/{b['mode']}] rc={b.get('verify_rc')}: {_clean_oneline(b.get('goal', ''), 110)}" for b in branches[:6]],
        ))
    if handles:
        extra_sections.append((
            f"VIRTUAL HANDLES ({len(handles)})",
            [f"- `{h['handle_id']}` [{h['kind']}] {h['line_count']}L/{h['byte_len']/1024.0:.1f}KB" for h in handles[:8]],
        ))
    if git_info.get("status"):
        st_lines = [f"- `{s}`" for s in git_info["status"][:12]]
        if git_info.get("diff_stat"):
            st_lines.append(f"- diff: `{git_info['diff_stat']}`")
        extra_sections.append((f"GIT STATUS ({len(git_info['status'])})", st_lines))
    if artifacts:
        extra_sections.append((f"BRAIN ARTIFACTS ({len(artifacts)})", [f"- `{a}`" for a in artifacts[:6]]))

    trailer = f"\n<!-- PCSC/{PCSC_SCHEMA_VERSION} id={ho_id} store=sqlite:handoff_capsules anchors={len(compact_anchors)} -->"
    trailer_b = _utf8_len(trailer)

    def _assemble_with_budget(target_cap: int, allow_full_cards: bool) -> str:
        body_cap = max(600, target_cap - trailer_b)
        parts: list[str] = ["\n".join(header_lines)]
        used_b = _utf8_len(parts[0])

        # Prefix-factored anchors section (secondary anchors if contract cards present, else all anchors)
        anc_title = f"SECONDARY ANCHORS ({len(sec_anchor_lines)}){pref_note}" if hotspot_rels else f"LIVE ANCHORS ({len(all_anchor_lines)}){pref_note}"
        anc_items = sec_anchor_lines if hotspot_rels else all_anchor_lines
        if anc_items:
            anc_hdr = f"\n\n## {anc_title}"
            anc_block = [anc_hdr]
            ab = _utf8_len(anc_hdr)
            anc_budget = min(int(body_cap * 0.25), body_cap - used_b - 120) if hotspot_rels else (body_cap - used_b - 120)
            for ln in anc_items:
                lb = _utf8_len("\n" + ln)
                if ab + lb > anc_budget and len(anc_block) > 1:
                    break
                anc_block.append("\n" + ln)
                ab += lb
            if len(anc_block) > 1:
                joined_a = "".join(anc_block)
                parts.append(joined_a)
                used_b += _utf8_len(joined_a)

        # Reserve room for compact open_tasks / extra sections at tail so cards never starve tasks
        tail_reserve = 0
        if extra_sections:
            if (admin_section and admin_section.strip()) and (ultracode_section and ultracode_section.strip()):
                tail_reserve = min(int(body_cap * 0.26), 1_950)
            else:
                tail_reserve = min(int(body_cap * 0.22), 1_600)

        # Core Contract Cards (adaptive water-filling; strict_cap=True for inline so NEVER overflows!)
        if hotspot_rels:
            cards_hdr = f"\n\n## CORE CONTRACT CARDS ({len(hotspot_rels)} | +=pub -=priv #=prot ~=pkg S=stat F=fin V=vol A=abs)"
            cards_avail = max(0, body_cap - used_b - tail_reserve - _utf8_len(cards_hdr) - 16)
            if cards_avail >= 240:
                weights = [
                    max(
                        0.7,
                        min(
                            2.0,
                            (
                                sum(len(c.get("fields") or []) + len(c.get("methods") or []) for c in (contracts[r].get("classes") or []))
                                or 10
                            ) / 40.0,
                        ),
                    )
                    for r in hotspot_rels
                ]
                rem_b = cards_avail
                rem_w = sum(weights) or 1.0
                card_chunks: list[str] = []
                min_card = 480 if allow_full_cards else 260
                for idx_c, (rel, w) in enumerate(zip(hotspot_rels, weights)):
                    left_c = len(hotspot_rels) - idx_c
                    if rem_b < 140:
                        break
                    if left_c > 1:
                        c_bud = min(int(rem_b * (w / rem_w)), max(140, rem_b - min(min_card, rem_b // left_c) * (left_c - 1)))
                        c_bud = max(min(min_card, rem_b), c_bud)
                    else:
                        c_bud = rem_b
                    c_bud = min(c_bud, rem_b)
                    ctext = _render_pcsc_v2_card(
                        contracts[rel],
                        clinit_unsafe,
                        card_byte_budget=c_bud,
                        strict_cap=(not allow_full_cards),
                    )
                    cb = _utf8_len(ctext) + 1
                    if (not allow_full_cards) and cb > rem_b:
                        ctext = ace_common._truncate_utf8_head(ctext, max(64, rem_b - 5), prefer_newline=True) + "\n..."
                        cb = _utf8_len(ctext) + 1
                    if cb <= rem_b or allow_full_cards:
                        card_chunks.append(ctext)
                        rem_b = max(0, rem_b - cb)
                    rem_w = max(0.3, rem_w - w)

                if card_chunks:
                    omitted_cards = len(hotspot_rels) - len(card_chunks)
                    omit_note = (
                        f"\n... (+{omitted_cards} more cards in full artifact `{artifact_path}`)"
                        if omitted_cards > 0 and artifact_path
                        else (f"\n... (+{omitted_cards} more cards in SQLite `handoff_capsules`)" if omitted_cards > 0 else "")
                    )
                    joined_c = cards_hdr + "\n" + "\n".join(card_chunks) + omit_note
                    if (not allow_full_cards) and used_b + _utf8_len(joined_c) > body_cap - 64:
                        joined_c = ace_common._truncate_utf8_head(joined_c, max(128, body_cap - used_b - 68), prefer_newline=True) + "\n..."
                    parts.append(joined_c)
                    used_b += _utf8_len(joined_c)

        # Pack remaining structured sections strictly within remaining body_cap
        for title, items in extra_sections:
            sec_hdr = f"\n\n## {title}"
            sec_hdr_b = _utf8_len(sec_hdr)
            if used_b + sec_hdr_b + 32 > body_cap:
                break
            block = [sec_hdr]
            block_b = sec_hdr_b
            added_any = False
            for it in items:
                ln = "\n" + it
                ln_b = _utf8_len(ln)
                if used_b + block_b + ln_b > body_cap - 16:
                    if not added_any:
                        rem_b = body_cap - used_b - block_b - 20
                        if rem_b > 48:
                            trimmed = ace_common._truncate_utf8_head(it, rem_b - 3, prefer_newline=False)
                            if trimmed:
                                piece = "\n" + trimmed + "..."
                                block.append(piece)
                                block_b += _utf8_len(piece)
                                added_any = True
                    break
                block.append(ln)
                block_b += ln_b
                added_any = True
            if added_any:
                joined = "".join(block)
                parts.append(joined)
                used_b += _utf8_len(joined)

        body = "".join(parts)
        if _utf8_len(body) > body_cap:
            body = ace_common._truncate_utf8_head(body, max(64, body_cap - 4), prefer_newline=True) + "\n..."
        full_out = body + trailer
        # FINAL HARD MATHEMATICAL INVARIANT: NEVER exceed target_cap!
        if _utf8_len(full_out) > target_cap:
            avail = max(0, target_cap - trailer_b - 4)
            body = ace_common._truncate_utf8_head(body, avail, prefer_newline=True) + "\n..."
            full_out = body + trailer
        if _utf8_len(full_out) > target_cap:
            full_out = ace_common._truncate_utf8_head(full_out, target_cap, prefer_newline=False)
        return full_out

    full_capsule_md = _assemble_with_budget(MAX_PCSC_FULL_ARTIFACT_BYTES, allow_full_cards=True)
    inline_md = _assemble_with_budget(inline_cap, allow_full_cards=False)
    return inline_md, full_capsule_md, manifest


def build_pcsc(
    root_cid: str,
    repo_root: str = "",
    summary: str = "",
    focus_files: list[str] | None = None,
    negative_proofs: list[str] | None = None,
    open_tasks: list[str] | None = None,
    max_tokens: int = 3200,
    max_bytes: int = MAX_PCSC_INLINE_BYTES,
    *,
    con: sqlite3.Connection | None = None,
    save: bool = True,
    source_mode: str = "live",
    extra_runs: list[dict[str, Any]] | None = None,
    extra_decisions: list[str] | None = None,
    extra_artifacts: list[str] | None = None,
    telemetry: dict[str, Any] | None = None,
    artifacts_dir: str | Path | None = None,
    max_hotspot_cards: int = 10,
    contracts_db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build and verify a PCSC v2 Proof-Carrying State Capsule:
    - Promotes ALL seen_files (`lines`, `symbol`, `contract`, `read_file`, `outline`) via AST enclosing_symbol()
    - Auto-embeds 0-LLM-token Core Contract Cards (`ace_contracts`)
    - Evicts duplicate JSON from Markdown (stores structured JSON in SQLite `handoff_capsules`)
    - Atomically writes full ~11.8 KB 10-card capsule to `<artifacts_dir>/ACE_HANDOFF_<id>.md`
    - Enforces STRICT HARD <= 9,400 B cutoff on returned inline `summary_md`!
    """
    eff_root = str(root_cid or "default").strip() or "default"
    base_root = str(repo_root or "").strip()
    repo_id = ""
    canon_repo = ""
    if base_root:
        repo_id, canon_repo = ace_common.ace_repo_id(base_root)

    own_con = con is None
    db = con if con is not None else ace_common.open_sqlite_wal(_resolve_state_db(), init_wal=True)
    try:
        if own_con or not db.in_transaction:
            ace_common.ensure_ace_state_schema(db)
            _ensure_handoffs_table(db)

        mutations = _load_mutations_map(db)

        # 1. Gather tree memory_entries
        mem_rows: list[tuple[Any, ...]] = []
        try:
            mem_rows = db.execute(
                "SELECT key, kind, value, files_json, updated_at FROM memory_entries "
                "WHERE root_cid=? ORDER BY CASE kind "
                "WHEN 'decision' THEN 1 WHEN 'blocker' THEN 2 WHEN 'todo' THEN 3 "
                "WHEN 'invariant' THEN 4 WHEN 'fact' THEN 5 WHEN 'file_digest' THEN 6 ELSE 7 END, "
                "updated_at DESC LIMIT 60",
                (eff_root,),
            ).fetchall()
        except sqlite3.OperationalError:
            pass

        # 2. Gather ALL recent seen_files slices (preserving EVERY lines/symbol/contract/read_file/outline read!)
        seen_rows: list[tuple[Any, ...]] = []
        try:
            seen_rows = db.execute(
                "SELECT norm_path, mode, range_str, ts FROM seen_files "
                "WHERE root_cid=? ORDER BY ts DESC LIMIT 80",
                (eff_root,),
            ).fetchall()
        except sqlite3.OperationalError:
            pass

        # 3. Gather exec_runs certificates
        runs: list[dict[str, Any]] = []
        seen_run_ids: set[str] = set()
        try:
            run_rows = db.execute(
                "SELECT run_id, rc, duration_ms, total_lines, cmd, cwd, created_at "
                "FROM exec_runs WHERE root_cid=? ORDER BY created_at DESC LIMIT 10",
                (eff_root,),
            ).fetchall()
            for rid, rc, dur_ms, tlines, cmd_s, cwd_s, cat in run_rows:
                runs.append({
                    "run_id": str(rid),
                    "rc": int(rc),
                    "duration_ms": int(dur_ms or 0),
                    "total_lines": int(tlines or 0),
                    "cmd": str(cmd_s or ""),
                    "cwd": str(cwd_s or ""),
                    "created_at": float(cat or 0.0),
                })
                seen_run_ids.add(str(rid))
        except sqlite3.OperationalError:
            pass
        if extra_runs:
            for r in extra_runs:
                rid = str(r.get("run_id") or "")
                if rid and rid in seen_run_ids:
                    continue
                runs.append({
                    "run_id": rid or f"oob_{len(runs)+1}",
                    "rc": int(r.get("rc", 0)),
                    "duration_ms": int(r.get("duration_ms") or 0),
                    "total_lines": int(r.get("total_lines") or 0),
                    "cmd": str(r.get("cmd") or ""),
                    "cwd": str(r.get("cwd") or ""),
                    "created_at": float(r.get("created_at") or 0.0),
                })

        # 4. Gather active/recent ace_branches
        branches: list[dict[str, Any]] = []
        try:
            if repo_id:
                br_rows = db.execute(
                    "SELECT branch_id, status, mode, goal, verify_rc, repo_root, updated_at "
                    "FROM ace_branches WHERE root_cid=? OR (repo_id=? AND status='active') "
                    "ORDER BY updated_at DESC LIMIT 8",
                    (eff_root, repo_id),
                ).fetchall()
            else:
                br_rows = db.execute(
                    "SELECT branch_id, status, mode, goal, verify_rc, repo_root, updated_at "
                    "FROM ace_branches WHERE root_cid=? ORDER BY updated_at DESC LIMIT 8",
                    (eff_root,),
                ).fetchall()
            for bid, st, md, goal, vrc, br_root, _ in br_rows:
                branches.append({
                    "branch_id": str(bid),
                    "status": str(st),
                    "mode": str(md),
                    "goal": str(goal or ""),
                    "verify_rc": vrc,
                    "repo_root": str(br_root or ""),
                })
                if not canon_repo and br_root and os.path.isdir(str(br_root)):
                    repo_id, canon_repo = ace_common.ace_repo_id(str(br_root))
        except sqlite3.OperationalError:
            pass

        # Fallback repo_root inference from exec_runs or seen_files
        if not canon_repo:
            for r in runs:
                if r.get("cwd") and os.path.isdir(r["cwd"]):
                    repo_id, canon_repo = ace_common.ace_repo_id(r["cwd"])
                    break
        if not canon_repo and seen_rows:
            for np, _, _, _ in seen_rows:
                if os.path.exists(str(np)):
                    repo_id, canon_repo = ace_common.ace_repo_id(str(np))
                    break

        # 5. Gather @h:xx virtual handles for root_cid
        handles: list[dict[str, Any]] = []
        try:
            h_rows = db.execute(
                "SELECT handle_id, kind, label, byte_len, line_count, sha1, last_used_at "
                "FROM ace_handles WHERE root_cid=? ORDER BY last_used_at DESC LIMIT 12",
                (eff_root,),
            ).fetchall()
            for hid, hkind, hlbl, hbl, hlc, hsha, hlu in h_rows:
                handles.append({
                    "handle_id": str(hid),
                    "kind": str(hkind),
                    "label": str(hlbl or ""),
                    "byte_len": int(hbl or 0),
                    "line_count": int(hlc or 0),
                    "sha1": str(hsha or "")[:12],
                    "last_used_at": float(hlu or 0.0),
                })
        except sqlite3.OperationalError:
            pass

        # 6. Gather repo_knowledge + symbol anchors (with body_sha256) for repo_id
        rk_invariants: list[str] = []
        rk_seen_keys: set[str] = set()
        rk_anchors_raw: list[dict[str, Any]] = []
        if repo_id:
            try:
                rka_cols = {
                    r[1] for r in db.execute("PRAGMA table_info(repo_knowledge_anchors)").fetchall()
                }
                sha256_sel = "COALESCE(body_sha256, '')" if "body_sha256" in rka_cols else "''"
                rk_rows = db.execute(
                    "SELECT id, key, kind, value, verified_at FROM repo_knowledge "
                    "WHERE repo_id=? ORDER BY CASE kind "
                    "WHEN 'invariant' THEN 1 WHEN 'hotspot' THEN 2 WHEN 'contract' THEN 3 "
                    "WHEN 'decision' THEN 4 ELSE 5 END, verified_at DESC LIMIT 15",
                    (repo_id,),
                ).fetchall()
                for eid, k, kind, val, ver_at in rk_rows:
                    rk_seen_keys.add(str(k).lower())
                    rk_invariants.append(f"- [{kind}] **{k}**: {_clean_oneline(val, 180)}")
                    anc_rows = db.execute(
                        f"SELECT rel_path, norm_path, symbol_name, body_sha1, {sha256_sel}, file_mtime_ns, file_size "
                        "FROM repo_knowledge_anchors WHERE entry_id=? LIMIT 4",
                        (eid,),
                    ).fetchall()
                    for rel_p, norm_p, sym_n, b_sha1, b_sha256, f_mt, f_sz in anc_rows:
                        abs_p = norm_p if os.path.isabs(str(norm_p)) else os.path.join(canon_repo, str(rel_p))
                        rk_anchors_raw.append({
                            "path": str(rel_p),
                            "abs_path": abs_p,
                            "symbol": str(sym_n or ""),
                            "line": 0,
                            "body_sha1": str(b_sha1 or ""),
                            "body_sha256": str(b_sha256 or ""),
                            "mtime_ns": int(f_mt or 0),
                            "size": int(f_sz if f_sz is not None else -1),
                            "note": f"rk:{k}",
                        })
            except sqlite3.OperationalError:
                pass

        # 7. Git HEAD + status
        is_git, git_branch, git_head = _read_git_head_fast(canon_repo) if canon_repo else (False, "", "")
        git_status_lines, git_diff_stat = _read_git_status_short(canon_repo) if is_git else ([], "")
        git_info = {
            "is_git": is_git,
            "branch": git_branch,
            "head": git_head,
            "status": git_status_lines,
            "diff_stat": git_diff_stat,
        }

        # 8. Assemble unified deduplicated Proof-Carrying Anchors (per-symbol SHA-256) + AST Contract Cards (PCSC v2.3)
        anchors: list[dict[str, Any]] = []
        seen_anc_keys: set[tuple[str, str]] = set()
        outline_cache: dict[str, tuple[Any, str] | None] = {}
        lines_cache: dict[str, list[str] | None] = {}
        graph_synced: set[str] = set()
        contracts_map: dict[str, dict[str, Any]] = {}
        contract_order: list[str] = []
        ccache: ace_contracts.ContractCache | None = None
        ccache_owned = False
        if canon_repo and os.path.isdir(canon_repo):
            ccache, ccache_owned = _acquire_hot_contract_cache(canon_repo, contracts_db_path=contracts_db_path)

        # Query Repo World Model 2.0 (verified invariants & canonical freshness)
        world_model_meta: dict[str, Any] | None = None
        if canon_repo and os.path.isdir(canon_repo):
            try:
                eff_sdb: Path | None = None
                if own_con:
                    eff_sdb = _resolve_state_db()
                else:
                    try:
                        db_list = db.execute("PRAGMA database_list").fetchall()
                        for _seq, dname, dfile in db_list:
                            if dname == "main" and dfile:
                                eff_sdb = Path(dfile)
                                break
                    except Exception:
                        eff_sdb = None
                if eff_sdb is not None and eff_sdb.is_file():
                    wm = ace_common.query_world_model(
                        canon_repo,
                        query=summary or "",
                        max_bytes=1_200,
                        state_db_path=eff_sdb,
                        contract_cache=ccache,
                    )
                    if isinstance(wm, dict):
                        world_model_meta = {
                            "found": bool(wm.get("found")),
                            "fresh": bool(wm.get("fresh")),
                            "git_head": str(wm.get("git_head") or ""),
                            "repo_fp": str(wm.get("repo_fp") or ""),
                        }
                        for inv in (wm.get("invariants") or [])[:8]:
                            if not isinstance(inv, dict):
                                continue
                            inv_k = str(inv.get("key") or inv.get("symbol") or "").strip()
                            inv_v = str(inv.get("value") or inv.get("summary") or "").strip()
                            if not inv_k and not inv_v:
                                continue
                            if inv_k and inv_k.lower() in rk_seen_keys:
                                continue
                            if inv_k:
                                rk_seen_keys.add(inv_k.lower())
                            inv_st = str(inv.get("status") or "FRESH").upper()
                            inv_kind = str(inv.get("kind") or "invariant")
                            rk_invariants.append(
                                f"- [{inv_kind}/{inv_st}] **{inv_k or 'world'}**: {_clean_oneline(inv_v, 180)}"
                            )
            except Exception:
                world_model_meta = None

        def _get_file_contract(abs_p: str, disp_p: str) -> dict[str, Any] | None:
            if disp_p in contracts_map:
                return contracts_map[disp_p]
            if not os.path.isfile(abs_p):
                return None
            ext = Path(abs_p).suffix.lower()
            if ext not in ace_contracts.EXT_TO_LANG:
                return None
            try:
                if ccache is not None and not disp_p.startswith("..") and not os.path.isabs(disp_p):
                    cd, _ = ccache.get_contract(disp_p)
                else:
                    cd = ace_contracts.extract_contract(abs_p, canon_repo or None)
                contracts_map[disp_p] = cd
                contract_order.append(disp_p)
                return cd
            except Exception:
                return None

        def _append_promoted_anchor(
            abs_p: str,
            disp_p: str,
            sym_name: str,
            start_line: int,
            end_line: int,
            body_sha1: str,
            body_sha256: str,
            mtime_ns: int,
            sz: int,
            note: str = "",
            sym_missing: bool = False,
        ) -> None:
            key = (ace_common.norm_path_key(abs_p), sym_name.lower())
            if key in seen_anc_keys:
                return
            seen_anc_keys.add(key)
            eff_sha256 = str(body_sha256 or "").strip()
            if not eff_sha256 and sym_name and start_line > 0 and not sym_missing:
                eff_sha256 = _body_sha256_for_span(abs_p, start_line, end_line or start_line, lines_cache)
            elif len(eff_sha256) == 16 and sym_name and start_line > 0 and not sym_missing:
                full_256 = _body_sha256_for_span(abs_p, start_line, end_line or start_line, lines_cache)
                if full_256:
                    eff_sha256 = full_256
            anchors.append({
                "path": disp_p,
                "abs_path": abs_p,
                "symbol": sym_name,
                "line": int(start_line or 0),
                "end_line": int(end_line or start_line or 0),
                "body_sha1": body_sha1,
                "body_sha256": eff_sha256,
                "mtime_ns": mtime_ns,
                "size": sz,
                "note": note,
                "symbol_missing": sym_missing,
            })

        def _add_live_anchor(raw_spec: str, note: str = "", seen_range: str = "", seen_mode: str = "") -> None:
            s = str(raw_spec or "").strip()
            if not s or s.startswith("@h:") or s.startswith("vm_heap:"):
                return
            if "::" in s:
                fp_part, sym_part = s.split("::", 1)
                fp_part, sym_part = fp_part.strip(), sym_part.strip()
            else:
                fp_part, sym_part = s, ""
            abs_p = fp_part if os.path.isabs(fp_part) else (os.path.abspath(os.path.join(canon_repo, fp_part)) if canon_repo else os.path.abspath(fp_part))
            disp_p = _rel_display_path(abs_p, canon_repo)
            try:
                st = os.stat(abs_p)
                mtime_ns = st.st_mtime_ns
                sz = st.st_size
            except OSError:
                _append_promoted_anchor(abs_p, disp_p, sym_part, 0, 0, "", "", 0, -1, note=note)
                return

            cd = _get_file_contract(abs_p, disp_p)
            if sym_part:
                line_no = 0
                end_no = 0
                b_sha1 = ""
                b_sha256 = ""
                found = False
                if cd is not None:
                    q_low = sym_part.lower()
                    # Search all classes, methods & functions in contract first
                    for cls in cd.get("classes") or []:
                        if cls["name"].lower() == q_low or cls["qualname"].lower() == q_low:
                            line_no, end_no = int(cls["start_line"]), int(cls["end_line"])
                            b_sha1 = str(cls.get("body_sha1") or "")
                            b_sha256 = str(cls.get("body_sha256") or "") or _body_sha256_for_span(abs_p, line_no, end_no, lines_cache)
                            found = True
                            sym_part = cls["qualname"]
                            break
                        for m in cls.get("methods") or []:
                            if m["name"].lower() == q_low or m["qualname"].lower() == q_low or m["qualname"].lower().endswith("." + q_low):
                                line_no, end_no = int(m["start_line"]), int(m["end_line"])
                                b_sha1 = str(m.get("body_sha1") or "")
                                b_sha256 = str(m.get("body_sha256") or "") or _body_sha256_for_span(abs_p, line_no, end_no, lines_cache)
                                found = True
                                sym_part = m["qualname"]
                                break
                        if found:
                            break
                    if not found:
                        for fn_k in ("functions", "glsl_functions"):
                            for fn in cd.get(fn_k) or []:
                                fn_qn = str(fn.get("qualname") or fn.get("name") or "")
                                fn_nm = str(fn.get("name") or "")
                                if fn_nm.lower() == q_low or fn_qn.lower() == q_low or fn_qn.lower().endswith("." + q_low):
                                    line_no, end_no = int(fn["start_line"]), int(fn["end_line"])
                                    b_sha1 = str(fn.get("body_sha1") or "")
                                    b_sha256 = str(fn.get("body_sha256") or "") or _body_sha256_for_span(abs_p, line_no, end_no, lines_cache)
                                    found = True
                                    sym_part = fn_qn or fn_nm
                                    break
                            if found:
                                break
                if not found:
                    line_no, end_no, b_sha1, b_sha256, found = _symbol_line_and_hashes(
                        abs_p, sym_part, outline_cache, lines_cache,
                        repo_root=canon_repo, rel_path=disp_p, graph_synced=graph_synced,
                    )
                _append_promoted_anchor(
                    abs_p, disp_p, sym_part, line_no, end_no,
                    b_sha1 if found else "", b_sha256 if found else "",
                    mtime_ns, sz,
                    note=note, sym_missing=not found,
                )
                return

            # Promote bare file / lines / contract / outline / read_file via AST enclosing_symbols_for_range()!
            if cd is not None:
                s_ln, e_ln = _parse_seen_range(seen_range) if seen_range else (None, None)
                promoted_syms = ace_contracts.enclosing_symbols_for_range(cd, s_ln, e_ln)
                # Always also anchor primary top-level type for complete file coverage
                primary_syms = ace_contracts.enclosing_symbols_for_range(cd, None, None)
                combined_syms = list(primary_syms) + [ps for ps in promoted_syms if ps not in primary_syms]
                if combined_syms:
                    for ps in combined_syms[:3]:
                        ps_sl = int(ps.get("start_line") or 1)
                        ps_el = int(ps.get("end_line") or ps_sl)
                        ps_256 = str(ps.get("body_sha256") or "") or _body_sha256_for_span(abs_p, ps_sl, ps_el, lines_cache)
                        _append_promoted_anchor(
                            abs_p,
                            disp_p,
                            ps["qualname"],
                            ps_sl,
                            ps_el,
                            str(ps.get("body_sha1") or ""),
                            ps_256,
                            mtime_ns,
                            sz,
                            note=note or (f"seen:{seen_mode}" if seen_mode else "ast_promoted"),
                        )
                    return

            _append_promoted_anchor(abs_p, disp_p, "", 0, 0, "", "", mtime_ns, sz, note=note)

        # Priority 1: explicit focus_files
        focus_rels_ordered: list[str] = []
        if focus_files:
            ff_list = [focus_files] if isinstance(focus_files, str) else list(focus_files)
            for ff in ff_list[:24]:
                if isinstance(ff, dict):
                    spec = f"{ff.get('path', '')}::{ff['symbol']}" if ff.get("symbol") else str(ff.get("path", ""))
                    _add_live_anchor(spec, note=str(ff.get("note") or ""))
                    fp_r = str(ff.get("path") or "")
                else:
                    spec = str(ff)
                    _add_live_anchor(spec)
                    fp_r = spec.split("::", 1)[0]
                if fp_r:
                    ap_r = fp_r if os.path.isabs(fp_r) else (os.path.abspath(os.path.join(canon_repo, fp_r)) if canon_repo else os.path.abspath(fp_r))
                    focus_rels_ordered.append(_rel_display_path(ap_r, canon_repo))

        # Priority 2: repo_knowledge symbol anchors
        for rka in rk_anchors_raw:
            key = (ace_common.norm_path_key(rka["abs_path"]), str(rka.get("symbol") or "").lower())
            if key in seen_anc_keys:
                continue
            seen_anc_keys.add(key)
            anchors.append(rka)
            if len(anchors) >= 36:
                break

        # Priority 3: git dirty files
        if is_git and git_status_lines and len(anchors) < 36:
            git_top = ace_common.find_git_root_fast(canon_repo) or canon_repo
            for st_ln in git_status_lines:
                if len(anchors) >= 36:
                    break
                st_code = st_ln[:2].strip()
                rel_f = st_ln[3:].strip().strip('"')
                if " -> " in rel_f:
                    rel_f = rel_f.split(" -> ", 1)[1].strip()
                full_f = os.path.join(git_top, rel_f)
                if os.path.isfile(full_f):
                    _add_live_anchor(full_f, note=f"git:{st_code}")

        # Priority 4: ALL seen_files slices (`lines`, `symbol`, `contract`, `read_file`, `outline`) promoted via AST!
        seen_freq: dict[str, int] = collections.Counter()
        for np, mode, rng, _ in seen_rows:
            if not os.path.isfile(str(np)):
                continue
            disp_s = _rel_display_path(str(np), canon_repo)
            seen_freq[disp_s] += 1
            if len(anchors) >= 48:
                continue
            sym_tag = ""
            if mode == "symbol" and str(rng).startswith("sym:"):
                sym_cand = str(rng)[4:].split(",", 1)[0].strip()
                if sym_cand:
                    sym_tag = f"::{sym_cand}"
            _add_live_anchor(
                f"{np}{sym_tag}",
                note=f"seen:{mode}",
                seen_range=str(rng or ""),
                seen_mode=str(mode or ""),
            )

        if ccache is not None and ccache_owned:
            ccache.close()

        # Cross-file <clinit> hazard propagation (2-pass superclass fixed point)
        clinit_unsafe: dict[str, bool] = {}
        for cd in contracts_map.values():
            for cls in cd.get("classes") or []:
                clinit_unsafe[cls["name"]] = bool(cls.get("clinit_details") or cls.get("clinit_hazards"))
        for _ in range(2):
            for cd in contracts_map.values():
                for cls in cd.get("classes") or []:
                    for sc in cls.get("extends") or []:
                        sc_base = sc.split("<")[0].strip()
                        if sc_base and clinit_unsafe.get(sc_base, False):
                            clinit_unsafe[cls["name"]] = True

        # Select top Core Contract Cards: explicit focus_files order first, then seen frequency
        focus_rank = {r: i for i, r in enumerate(focus_rels_ordered)}
        hotspot_rels = sorted(
            contracts_map.keys(),
            key=lambda r: (focus_rank.get(r, 999), -seen_freq.get(r, 0), contract_order.index(r)),
        )[:max(0, int(max_hotspot_cards))]

        # Pre-flight verify ALL anchors (<15 ms on warm/live stat!)
        ver_info = _verify_anchor_list(anchors, canon_repo, mutations=mutations, recorded_at_ns=0)

        # 9. Partition memory_entries into open_tasks, negative_proofs, decisions_and_facts
        tasks_out: list[str] = [str(t) for t in (open_tasks or []) if str(t).strip()]
        neg_out: list[str] = [str(n) for n in (negative_proofs or []) if str(n).strip()]
        decisions_out: list[str] = list(extra_decisions or [])
        stale_mem_cnt = 0

        for k, kind, val, fj, _ in mem_rows:
            stale_files = _check_mem_files_staleness(fj, mutations)
            if stale_files:
                stale_mem_cnt += 1
            st_tag = f" [STALE: {', '.join(stale_files)}]" if stale_files else ""
            kl = str(k).lower()
            if kind == "todo":
                tasks_out.append(f"{k}{st_tag}: {val}")
            elif kind == "blocker" or kl.startswith("neg_") or kl.startswith("ruled_out"):
                neg_out.append(f"{k}{st_tag}: {val}")
            else:
                decisions_out.append(f"- [{kind}] **{k}**{st_tag}: {_clean_oneline(val, 220)}")

        for r in runs[:8]:
            if int(r["rc"]) != 0:
                np_msg = f"cmd failed (rc={r['rc']}, {r['run_id']}): {_clean_oneline(r['cmd'], 110)}"
                if np_msg not in neg_out:
                    neg_out.append(np_msg)

        tasks_out = list(dict.fromkeys(tasks_out))
        neg_out = list(dict.fromkeys(neg_out))

        day = datetime.datetime.now().strftime("%Y%m%d")
        ho_id = f"HO2-{day}-{uuid.uuid4().hex[:6]}"

        # Resolve atomic artifact path: explicit artifacts_dir -> brain/<root_cid> -> %TEMP%/ace_handoffs
        resolved_art_dir: Path | None = None
        if artifacts_dir is not None and str(artifacts_dir).strip():
            resolved_art_dir = Path(artifacts_dir)
        elif save:
            resolved_art_dir = resolve_handoff_artifacts_dir(None, eff_root)
        artifact_path_str = str(resolved_art_dir / f"ACE_HANDOFF_{ho_id}.md") if resolved_art_dir is not None else ""

        # Collect modified symbols summary from dirty/edited/mutated anchors
        modified_symbols: list[str] = []
        seen_mod_syms: set[str] = set()
        for anc in anchors:
            nt = str(anc.get("note") or "")
            np_k = ace_common.norm_path_key(str(anc.get("abs_path") or anc.get("path") or ""))
            is_mod = nt.startswith(("git:", "edited")) or (np_k in mutations)
            if not is_mod:
                continue
            sym_s = f"::{anc['symbol']}" if anc.get("symbol") else ""
            sl_i = int(anc.get("line") or 0)
            el_i = int(anc.get("end_line") or sl_i)
            sha_t = str(anc.get("body_sha256") or "")[:16] or str(anc.get("body_sha1") or "")[:6]
            span_t = f"[L{sl_i}-{el_i}:{sha_t}]" if (sl_i and sha_t) else (f"[L{sl_i}-{el_i}]" if sl_i else "")
            lbl = f"- `{anc['path']}{sym_s}`{span_t}" + (f" ({nt})" if nt else "")
            if lbl not in seen_mod_syms:
                seen_mod_syms.add(lbl)
                modified_symbols.append(lbl)

        admin_section_md = ""
        ultracode_section_md = ""
        uc_enabled_flag = False
        try:
            uc_enabled_flag = ace_common.is_ultracode_enabled()
        except Exception:
            uc_enabled_flag = False
        try:
            if ace_common.get_autonomy_mode() == "admin":
                import ace_admin
                db_file_str = ace_common._sqlite_db_cache_key(db) or str(_resolve_state_db())
                admin_section_md = ace_admin.format_pcsc_admin_section(
                    eff_root,
                    repo_root=canon_repo,
                    max_bytes=400 if uc_enabled_flag else 450,
                    ace_db=db_file_str,
                )
        except Exception:
            admin_section_md = ""

        if uc_enabled_flag:
            try:
                import ace_ultracode
                db_file_str = ace_common._sqlite_db_cache_key(db) or str(_resolve_state_db())
                uc_cap = 400 if admin_section_md else 450
                ultracode_section_md = ace_ultracode.format_pcsc_ultracode_section(
                    eff_root,
                    repo_root=canon_repo,
                    max_bytes=uc_cap,
                    ace_db=db_file_str,
                )
            except Exception:
                ultracode_section_md = ""

        summary_md, full_capsule_md, manifest = _render_pcsc_v2_markdown(
            ho_id=ho_id,
            root_cid=eff_root,
            source_mode=source_mode,
            repo_root=canon_repo,
            repo_id=repo_id,
            git_info=git_info,
            summary=summary,
            telemetry=telemetry,
            anchors=anchors,
            ver_info=ver_info,
            contracts=contracts_map,
            clinit_unsafe=clinit_unsafe,
            hotspot_rels=hotspot_rels,
            open_tasks=tasks_out,
            negative_proofs=neg_out,
            decisions_and_facts=decisions_out,
            repo_invariants=rk_invariants,
            modified_symbols=modified_symbols,
            world_model_meta=world_model_meta,
            runs=runs,
            branches=branches,
            handles=handles,
            artifacts=list(extra_artifacts or []),
            artifact_path=artifact_path_str,
            max_tokens=max_tokens,
            max_bytes=min(int(max_bytes or MAX_PCSC_INLINE_BYTES), MAX_PCSC_INLINE_BYTES),
            admin_section=admin_section_md,
            ultracode_section=ultracode_section_md,
        )

        # Atomically write full ~11.8 KB 10-card capsule to disk artifact (with temp fallback on OSError)
        artifact_written = False
        if artifact_path_str:
            try:
                _atomic_write_text(Path(artifact_path_str), full_capsule_md + "\n")
                artifact_written = True
            except OSError:
                fb_path = Path(tempfile.gettempdir()) / "ace_handoffs" / f"ACE_HANDOFF_{ho_id}.md"
                if str(fb_path) != artifact_path_str:
                    try:
                        _atomic_write_text(fb_path, full_capsule_md + "\n")
                        artifact_path_str = str(fb_path)
                        manifest["artifact_path"] = artifact_path_str
                        artifact_written = True
                    except OSError:
                        artifact_path_str = ""
                        manifest["artifact_path"] = ""
                else:
                    artifact_path_str = ""
                    manifest["artifact_path"] = ""

        manifest_json_str = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
        inline_bytes = _utf8_len(summary_md)
        full_bytes = _utf8_len(full_capsule_md)
        stats_payload = {
            "pcsc_version": PCSC_SCHEMA_VERSION,
            "source": source_mode,
            "entries": len(mem_rows),
            "stale": stale_mem_cnt + ver_info["stale"],
            "files": len({a["path"] for a in anchors}),
            "anchors": len(anchors),
            "symbol_anchored_files": manifest["symbol_anchored_files"],
            "hotspot_cards": len(hotspot_rels),
            "inline_bytes": inline_bytes,
            "full_capsule_bytes": full_bytes,
            "duplicate_json_in_md_bytes": 0,
            "artifact_path": artifact_path_str,
            "runs": len(runs),
            "branches": len(branches),
            "handles": len(handles),
            "verify_ms": ver_info["elapsed_ms"],
            "manifest": manifest,
        }
        if telemetry:
            stats_payload["telemetry"] = telemetry

        saved = False
        if save:
            own_tx = not db.in_transaction
            if own_tx:
                db.execute("BEGIN IMMEDIATE")
            try:
                _ensure_handoffs_table(db)
                now_ts = time.time()
                db.execute(
                    "INSERT OR REPLACE INTO handoff_capsules("
                    "handoff_id, schema_ver, root_cid, repo_id, repo_root, created_at, "
                    "summary_md, full_md, artifact_path, manifest_json, stats_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        ho_id, PCSC_SCHEMA_VERSION, eff_root, repo_id, canon_repo, now_ts,
                        summary_md, full_capsule_md, artifact_path_str, manifest_json_str,
                        json.dumps(stats_payload, ensure_ascii=False),
                    ),
                )
                db.execute(
                    "INSERT OR REPLACE INTO handoffs(handoff_id, root_cid, created_at, summary_md, stats_json) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (ho_id, eff_root, now_ts, summary_md, json.dumps(stats_payload, ensure_ascii=False)),
                )
                if own_tx:
                    db.execute("COMMIT")
                saved = True
            except Exception:
                if own_tx:
                    try:
                        db.execute("ROLLBACK")
                    except Exception:
                        pass
                raise

        return {
            "handoff_id": ho_id,
            "schema": f"PCSC/{PCSC_SCHEMA_VERSION}",
            "root_cid": eff_root,
            "repo_root": canon_repo,
            "repo_id": repo_id,
            "git": git_info,
            "anchors": anchors,
            "verification": {
                "total": ver_info["total"],
                "fresh": ver_info["fresh"],
                "stale": ver_info["stale"],
                "missing": ver_info["missing"],
                "unknown": ver_info.get("unknown", 0),
                "elapsed_ms": ver_info["elapsed_ms"],
            },
            "verified_at_ns": int(manifest.get("verified_at_ns") or 0),
            "runs": runs,
            "branches": branches,
            "handles": handles,
            "entries_count": len(mem_rows),
            "repo_knowledge_count": len(rk_invariants),
            "hotspot_cards": len(hotspot_rels),
            "summary_md": summary_md,
            "full_capsule_md": full_capsule_md,
            "artifact_path": artifact_path_str,
            "artifact_written": artifact_written,
            "chars": len(summary_md),
            "utf8_bytes": inline_bytes,
            "full_capsule_bytes": full_bytes,
            "duplicate_json_in_md_bytes": 0,
            "est_tokens": int(round(len(summary_md) / 3.75)),
            "saved": saved,
            "telemetry": telemetry,
            "llm_tokens_spent": 0,
        }
    finally:
        if own_con:
            db.close()


def pack_handoff(
    root_cid: str,
    repo_root: str = "",
    summary: str = "",
    focus_files: list[str] | None = None,
    negative_proofs: list[str] | None = None,
    open_tasks: list[str] | None = None,
    *,
    max_bytes: int = MAX_PCSC_INLINE_BYTES,
    max_tokens: int = 3200,
    max_hotspot_cards: int = 10,
    artifacts_dir: str | Path | None = None,
    con: sqlite3.Connection | None = None,
    contracts_db_path: str | Path | None = None,
    save: bool = True,
) -> dict[str, Any]:
    """Canonical AntiLimity v0.1.4 PCSC v2.3 pack_handoff entrypoint (strict <= 8,400 B inline + atomic disk artifact)."""
    return build_pcsc(
        root_cid=root_cid,
        repo_root=repo_root,
        summary=summary,
        focus_files=focus_files,
        negative_proofs=negative_proofs,
        open_tasks=open_tasks,
        max_tokens=max_tokens,
        max_bytes=min(int(max_bytes or MAX_PCSC_INLINE_BYTES), MAX_PCSC_INLINE_BYTES),
        con=con,
        save=save,
        artifacts_dir=artifacts_dir,
        max_hotspot_cards=max_hotspot_cards,
        contracts_db_path=contracts_db_path,
    )


# -------------------- ZERO-DEPENDENCY PROTOBUF + RO CONV DB READER --------------------
def _parse_pb_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    out: list[tuple[int, int, Any]] = []
    n = len(buf)
    pos = 0
    while pos < n:
        # Read varint tag
        tag = 0
        shift = 0
        while pos < n:
            b = buf[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
            if shift > 63:
                return out
        fn = tag >> 3
        wt = tag & 0x7
        if fn <= 0:
            break
        if wt == 0:
            val = 0
            shift = 0
            while pos < n:
                b = buf[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
                if shift > 63:
                    return out
            out.append((fn, wt, val))
        elif wt == 1:
            if pos + 8 > n:
                break
            out.append((fn, wt, buf[pos : pos + 8]))
            pos += 8
        elif wt == 2:
            ln = 0
            shift = 0
            while pos < n:
                b = buf[pos]
                pos += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
                if shift > 63:
                    return out
            if ln < 0 or pos + ln > n:
                break
            out.append((fn, wt, buf[pos : pos + ln]))
            pos += ln
        elif wt == 5:
            if pos + 4 > n:
                break
            out.append((fn, wt, buf[pos : pos + 4]))
            pos += 4
        else:
            break
    return out


def _parse_gen_metadata_blob(blob: bytes) -> dict[str, Any]:
    res: dict[str, Any] = {
        "in_tok": 0,
        "out_tok": 0,
        "cache_read": 0,
        "think_tok": 0,
        "vis_out_tok": 0,
        "model": "",
    }
    for fn, wt, val in _parse_pb_fields(blob):
        if fn == 1 and wt == 2:
            for sf, swt, sv in _parse_pb_fields(val):
                if sf == 4 and swt == 2:
                    for uf, uwt, uv in _parse_pb_fields(sv):
                        if uf == 2 and uwt == 0:
                            res["in_tok"] = int(uv)
                        elif uf == 3 and uwt == 0:
                            res["out_tok"] = int(uv)
                        elif uf == 5 and uwt == 0:
                            res["cache_read"] = int(uv)
                        elif uf == 9 and uwt == 0:
                            res["think_tok"] = int(uv)
                        elif uf == 10 and uwt == 0:
                            res["vis_out_tok"] = int(uv)
                elif sf == 19 and swt == 2:
                    res["model"] = sv.decode("utf-8", errors="replace")
    res["prompt_tokens"] = res["in_tok"] + res["cache_read"]
    return res


def _extract_step_ts(meta_blob: bytes | None) -> float:
    if not meta_blob:
        return 0.0
    try:
        for fn, wt, val in _parse_pb_fields(meta_blob):
            if fn == 1 and wt == 2:
                for sf, swt, sv in _parse_pb_fields(val):
                    if sf == 1 and swt == 0 and int(sv) > 1_600_000_000:
                        return float(sv)
    except Exception:
        pass
    return 0.0


def _read_conv_db_ro(cid: str) -> dict[str, Any]:
    """Strictly read-only (?mode=ro) telemetry snapshot from conversations/<cid>.db."""
    db_path = _find_conv_db_path(cid)
    info: dict[str, Any] = {
        "db_found": db_path.is_file(),
        "steps_count": 0,
        "user_msgs": 0,
        "checkpoints": 0,
        "gen_calls": 0,
        "last_prompt_tokens": 0,
        "peak_prompt_tokens": 0,
        "last_in_tokens": 0,
        "last_cache_read": 0,
        "model": "",
        "last_step_ts": 0.0,
    }
    if not db_path.is_file():
        return info

    base_uri = "file:" + quote(str(db_path.resolve()).replace("\\", "/"), safe="/:")
    con: sqlite3.Connection | None = None
    for suffix in ("?mode=ro", "?mode=ro&immutable=1"):
        try:
            con = sqlite3.connect(base_uri + suffix, uri=True, timeout=1.5)
            break
        except sqlite3.Error:
            con = None
    if con is None:
        return info

    try:
        info["steps_count"] = int(con.execute("SELECT COUNT(*) FROM steps").fetchone()[0])
        info["user_msgs"] = int(con.execute("SELECT COUNT(*) FROM steps WHERE step_type=14").fetchone()[0])
        info["checkpoints"] = int(con.execute("SELECT COUNT(*) FROM steps WHERE step_type=23").fetchone()[0])
        info["gen_calls"] = int(con.execute("SELECT COUNT(*) FROM gen_metadata").fetchone()[0])

        for (mblob,) in con.execute("SELECT metadata FROM steps ORDER BY idx DESC LIMIT 8").fetchall():
            ts = _extract_step_ts(mblob)
            if ts > info["last_step_ts"]:
                info["last_step_ts"] = ts
                break

        # Read recent <=16 MiB gen_metadata blobs for latest & near-peak prompt tokens (<3 ms)
        rows = con.execute(
            "SELECT idx, data FROM gen_metadata WHERE length(data) <= ? ORDER BY idx DESC LIMIT 12",
            (MAX_GEN_BLOB_BYTES,),
        ).fetchall()
        for idx_i, (_, blob) in enumerate(rows):
            u = _parse_gen_metadata_blob(blob)
            pt = int(u["prompt_tokens"])
            if idx_i == 0:
                info["last_prompt_tokens"] = pt
                info["last_in_tokens"] = int(u["in_tok"])
                info["last_cache_read"] = int(u["cache_read"])
                if u["model"]:
                    info["model"] = u["model"]
            if pt > info["peak_prompt_tokens"]:
                info["peak_prompt_tokens"] = pt
    except sqlite3.Error:
        pass
    finally:
        con.close()
    return info


def _unquote_tc_arg(val: Any) -> Any:
    if not isinstance(val, str):
        return val
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] in "[{" and s[-1] in "]}")):
        try:
            return json.loads(s)
        except Exception:
            return val
    return val


def _extract_transcript_oob(cid: str) -> dict[str, Any]:
    """Stream-parse brain/<cid>/.system_generated/logs/transcript.jsonl across all 3 Antigravity dirs with 0 LLM tokens."""
    tpath = _find_transcript_path(cid)
    out: dict[str, Any] = {
        "transcript_found": tpath.is_file(),
        "transcript_bytes": tpath.stat().st_size if tpath.is_file() else 0,
        "lines_parsed": 0,
        "planner_turns": 0,
        "user_turns": 0,
        "checkpoints": 0,
        "model": "",
        "last_prompt_tokens": 0,
        "peak_prompt_tokens": 0,
        "sum_output_tokens": 0,
        "first_ts": 0.0,
        "last_ts": 0.0,
        "last_user_request": "",
        "last_focus": "",
        "planner_notes": [],
        "edited_files": {},  # path -> count
        "read_files": {},    # path -> count
        "symbol_reads": [],  # "path::sym"
        "runs": [],
        "open_tasks": [],
        "done_tasks": [],
        "negative_proofs": [],
        "subagent_count": 0,
    }
    if not tpath.is_file():
        return out

    pending_cmds: list[dict[str, str]] = []
    recent_planner_msgs: list[str] = []

    def _pop_pending_cmd(res_id: str, want_tool: str) -> dict[str, str] | None:
        if not pending_cmds:
            return None
        # Priority 1: exact tool_call_id / id match (prevents parallel tool mismatch!)
        if res_id:
            for idx_p, item in enumerate(pending_cmds):
                if item.get("id") == res_id:
                    return pending_cmds.pop(idx_p)
        # Priority 2: tool-type-aware FIFO fallback when IDs are absent
        if want_tool:
            for idx_p, item in enumerate(pending_cmds):
                if item.get("tool") == want_tool:
                    return pending_cmds.pop(idx_p)
        # Priority 3: plain FIFO fallback
        return pending_cmds.pop(0)

    with open(tpath, "r", encoding="utf-8", errors="replace") as fh:
        for raw_ln in fh:
            if not raw_ln.strip():
                continue
            try:
                obj = json.loads(raw_ln)
            except Exception:
                continue
            out["lines_parsed"] += 1
            ts = _parse_iso_ts(obj.get("created_at", ""))
            if ts > 0:
                if out["first_ts"] == 0.0:
                    out["first_ts"] = ts
                if ts > out["last_ts"]:
                    out["last_ts"] = ts

            etype = str(obj.get("type") or "")
            if etype == "CHECKPOINT":
                out["checkpoints"] += 1
                continue

            if etype == "USER_INPUT":
                out["user_turns"] += 1
                raw_c = str(obj.get("content") or "").strip()
                raw_c = re.sub(r"</?USER_REQUEST>", "", raw_c).strip()
                if raw_c:
                    out["last_user_request"] = _redact_secrets(raw_c[:600])
                continue

            if etype == "PLANNER_RESPONSE":
                out["planner_turns"] += 1
                mdl = str(obj.get("model") or "")
                if mdl:
                    out["model"] = mdl
                in_t = int(obj.get("input_tokens") or 0)
                cr_t = int(obj.get("cache_read_tokens") or 0)
                out_t = int(obj.get("output_tokens") or 0)
                pt = in_t + cr_t
                if pt > 0:
                    out["last_prompt_tokens"] = pt
                    if pt > out["peak_prompt_tokens"]:
                        out["peak_prompt_tokens"] = pt
                out["sum_output_tokens"] += out_t

                vis = str(obj.get("content") or "").strip()
                if vis:
                    vis_clean = re.sub(r"^\[abuse\|gpt\]\s*", "", vis).strip()
                    if len(vis_clean) >= 20:
                        recent_planner_msgs.append(_clean_oneline(vis_clean, 260))
                        if len(recent_planner_msgs) > 5:
                            recent_planner_msgs.pop(0)

                # Retain ID-tagged pending calls across turns (for async/delayed results), drop stale untagged calls
                pending_cmds = [p for p in pending_cmds if p.get("id")][-32:]
                for tc in (obj.get("tool_calls") or []):
                    if not isinstance(tc, dict):
                        continue
                    tname = str(tc.get("name") or "")
                    tc_id = str(tc.get("tool_call_id") or tc.get("id") or tc.get("call_id") or "").strip()
                    targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}

                    if tname == "update_focus":
                        f_val = _unquote_tc_arg(targs.get("focus"))
                        if isinstance(f_val, str) and f_val.strip():
                            out["last_focus"] = _clean_oneline(f_val, 180)
                    elif tname == "update_steps":
                        steps_val = _unquote_tc_arg(targs.get("steps"))
                        if isinstance(steps_val, list):
                            open_l: list[str] = []
                            done_l: list[str] = []
                            for st_item in steps_val:
                                if not isinstance(st_item, dict):
                                    continue
                                title = str(st_item.get("title") or "").strip()
                                status = str(st_item.get("status") or "").lower()
                                if not title:
                                    continue
                                if status == "done":
                                    done_l.append(title)
                                else:
                                    prefix = "[in_progress] " if status == "in_progress" else ""
                                    open_l.append(prefix + title)
                            out["open_tasks"] = open_l
                            out["done_tasks"] = done_l
                    elif tname in ("edit_file", "write_file", "replace_file_content", "multi_replace_file_content"):
                        p = _unquote_tc_arg(targs.get("Path") or targs.get("TargetFile") or targs.get("path"))
                        if isinstance(p, str) and p.strip():
                            out["edited_files"][p.strip()] = out["edited_files"].get(p.strip(), 0) + 1
                    elif tname in ("read_file", "mcp_ace_read", "view_file"):
                        p = _unquote_tc_arg(targs.get("Path") or targs.get("AbsolutePath") or targs.get("path"))
                        if isinstance(p, str) and p.strip() and not p.startswith("@h:"):
                            out["read_files"][p.strip()] = out["read_files"].get(p.strip(), 0) + 1
                            sym = _unquote_tc_arg(targs.get("symbol"))
                            if isinstance(sym, str) and sym.strip():
                                out["symbol_reads"].append(f"{p.strip()}::{sym.strip().split(',', 1)[0].strip()}")
                    elif tname == "run_command":
                        cmd = _unquote_tc_arg(targs.get("CommandLine") or targs.get("command") or "")
                        if isinstance(cmd, str) and cmd.strip():
                            pending_cmds.append({"id": tc_id, "tool": "run_command", "cmd": cmd.strip()})
                    elif tname == "mcp_ace_exec":
                        act = str(_unquote_tc_arg(targs.get("action") or "run") or "run").strip().lower()
                        if act == "run":
                            cmd = _unquote_tc_arg(targs.get("cmd") or "")
                            if isinstance(cmd, str) and cmd.strip():
                                pending_cmds.append({"id": tc_id, "tool": "mcp_ace_exec", "cmd": cmd.strip()})
                        elif act == "diagnose":
                            cmd = _unquote_tc_arg(targs.get("cmd") or targs.get("verify_cmd") or "")
                            br = _unquote_tc_arg(targs.get("branch_id") or "")
                            lbl = cmd.strip() if isinstance(cmd, str) and cmd.strip() else f"diagnose({br or 'repo'})"
                            pending_cmds.append({"id": tc_id, "tool": "mcp_ace_exec:diagnose", "cmd": f"[diagnose] {lbl}"})
                    elif tname in ("mcp_ace_vm", "ace_vm"):
                        vmode = str(_unquote_tc_arg(targs.get("mode") or "query") or "query").strip().lower()
                        vact = str(_unquote_tc_arg(targs.get("action") or "") or "").strip().lower()
                        vbr = str(_unquote_tc_arg(targs.get("branch_id") or "") or "").strip()
                        vcode = _unquote_tc_arg(targs.get("code") or "")
                        vsum = _unquote_tc_arg(targs.get("toolSummary") or "")
                        if vact == "read_handle" or (not vcode and targs.get("handle_id")):
                            vhid = str(_unquote_tc_arg(targs.get("handle_id") or "") or "").strip()
                            vm_cmd = f"[vm:read_handle] {vhid}"
                        else:
                            first_ln = ""
                            if isinstance(vcode, str):
                                for cln in vcode.splitlines():
                                    s_cln = cln.strip()
                                    if s_cln and not s_cln.startswith("#"):
                                        first_ln = s_cln
                                        break
                            br_tag = f" branch={vbr}" if vbr else ""
                            detail = str(vsum).strip() if isinstance(vsum, str) and str(vsum).strip() else first_ln
                            vm_cmd = f"[vm:{vmode}{br_tag}] {detail}" if detail else f"[vm:{vmode}{br_tag}]"
                        pending_cmds.append({"id": tc_id, "tool": "mcp_ace_vm", "cmd": vm_cmd})
                    elif tname == "invoke_subagent":
                        out["subagent_count"] += 1
                continue

            if etype in ("GENERIC", "TOOL_RESULT") and pending_cmds:
                c = str(obj.get("content") or "")
                res_id = str(obj.get("tool_call_id") or obj.get("call_id") or obj.get("id") or "").strip()
                m_ace = _ACE_EXEC_RE.search(c)
                m_diag = _ACE_DIAGNOSE_RE.search(c)
                m_vm = _ACE_VM_RE.search(c)
                m_rc = _EXIT_CODE_RE.search(c)
                if m_diag and (not m_vm or m_diag.start() < m_vm.start()):
                    cmd_info = _pop_pending_cmd(res_id, "mcp_ace_exec:diagnose")
                    if cmd_info is None:
                        continue
                    hdr_body = m_diag.group(1)
                    rc_m = re.search(r"\brc=(-?\d+)", hdr_body)
                    ms_m = re.search(r"\bms=([0-9.]+)", hdr_body)
                    rc = int(rc_m.group(1)) if rc_m else 0
                    dur_ms = int(round(float(ms_m.group(1)))) if ms_m else 0
                    rid = f"diag_{obj.get('step_index', len(out['runs'])+1)}"
                    out["runs"].append({
                        "run_id": rid,
                        "rc": rc,
                        "duration_ms": dur_ms,
                        "total_lines": 0,
                        "cmd": _clean_oneline(cmd_info["cmd"], 140),
                        "created_at": ts,
                    })
                    if rc != 0:
                        out["negative_proofs"].append(
                            f"diagnose rc={rc} on `{_clean_oneline(cmd_info['cmd'], 100)}`"
                        )
                elif m_vm:
                    cmd_info = _pop_pending_cmd(res_id, "mcp_ace_vm")
                    if cmd_info is None:
                        continue
                    hdr_body = m_vm.group(1)
                    st_m = re.search(r"\bstatus=([A-Za-z0-9_]+)", hdr_body)
                    ms_m = re.search(r"\bvm_ms=([0-9.]+)", hdr_body)
                    st_val = st_m.group(1).lower() if st_m else "ok"
                    dur_ms = int(round(float(ms_m.group(1)))) if ms_m else 0
                    rc = 0 if st_val == "ok" else (-1 if st_val == "timeout" else 1)
                    rid = f"vm_{obj.get('step_index', len(out['runs'])+1)}"
                    out["runs"].append({
                        "run_id": rid,
                        "rc": rc,
                        "duration_ms": dur_ms,
                        "total_lines": 0,
                        "cmd": _clean_oneline(cmd_info["cmd"], 140),
                        "created_at": ts,
                    })
                    if rc != 0:
                        out["negative_proofs"].append(
                            f"vm status={st_val} on `{_clean_oneline(cmd_info['cmd'], 100)}`"
                        )
                elif m_ace or m_rc:
                    want_tool = "mcp_ace_exec" if m_ace else "run_command"
                    cmd_info = _pop_pending_cmd(res_id, want_tool)
                    if cmd_info is None:
                        continue
                    if m_ace:
                        rid = m_ace.group(1)
                        rc = -1 if m_ace.group(2) == "TIMEOUT" else int(m_ace.group(3))
                    else:
                        rid = f"step_{obj.get('step_index', len(out['runs'])+1)}"
                        rc = int(m_rc.group(1))
                    out["runs"].append({
                        "run_id": rid,
                        "rc": rc,
                        "duration_ms": 0,
                        "total_lines": 0,
                        "cmd": _clean_oneline(cmd_info["cmd"], 140),
                        "created_at": ts,
                    })
                    if rc != 0:
                        out["negative_proofs"].append(
                            f"exit rc={rc} on `{_clean_oneline(cmd_info['cmd'], 100)}`"
                        )

    out["planner_notes"] = recent_planner_msgs[-3:]
    # Keep most recent runs & negative proofs
    out["runs"] = out["runs"][-10:][::-1]
    out["negative_proofs"] = list(dict.fromkeys(out["negative_proofs"][-8:]))
    out["symbol_reads"] = list(dict.fromkeys(out["symbol_reads"][-12:]))
    return out


def _list_brain_artifacts(cid: str) -> list[str]:
    bdir = _find_brain_dir(cid)
    if bdir is None or not bdir.is_dir():
        return []
    items: list[tuple[float, str]] = []
    try:
        for p in bdir.glob("*.md"):
            if p.name.endswith(".resolved") or ".resolved." in p.name:
                continue
            try:
                st = p.stat()
                title = ""
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    for _ in range(8):
                        ln = fh.readline()
                        if not ln:
                            break
                        s = ln.strip()
                        if s.startswith("#"):
                            title = _clean_oneline(s.lstrip("#").strip(), 70)
                            break
                lbl = f"{p.name} ({st.st_size // 1024}KB)" + (f": {title}" if title else "")
                items.append((st.st_mtime, lbl))
            except OSError:
                continue
    except OSError:
        pass
    items.sort(key=lambda x: x[0], reverse=True)
    return [lbl for _, lbl in items[:8]]


def _infer_repo_root_from_paths(paths: list[str]) -> str:
    """Find best repo root from edited/read file paths (preferring a Git root)."""
    dir_counts: dict[str, int] = {}
    for p in paths:
        if not p or not os.path.isabs(p):
            continue
        if not os.path.exists(p):
            continue
        gt = ace_common.find_git_root_fast(p)
        if gt:
            dir_counts[gt] = dir_counts.get(gt, 0) + 10
        else:
            d = os.path.dirname(p) if os.path.isfile(p) else p
            dir_counts[d] = dir_counts.get(d, 0) + 1
    if not dir_counts:
        return ""
    return max(dir_counts.items(), key=lambda x: x[1])[0]


def extract_out_of_band(
    cid: str,
    repo_root: str = "",
    max_tokens: int = 3200,
    max_bytes: int = MAX_PCSC_INLINE_BYTES,
    *,
    save: bool = True,
) -> dict[str, Any]:
    """Zero-Token Out-of-Band Recovery from any cold/stale Antigravity conversation ID."""
    clean_cid = str(cid or "").strip()
    if not clean_cid:
        raise ValueError("cid is required")

    t0 = time.perf_counter()
    tr = _extract_transcript_oob(clean_cid)
    db_info = _read_conv_db_ro(clean_cid)
    artifacts = _list_brain_artifacts(clean_cid)

    now = time.time()
    last_ts = max(float(tr.get("last_ts") or 0.0), float(db_info.get("last_step_ts") or 0.0))
    idle_min = round((now - last_ts) / 60.0, 1) if last_ts > 0 else None

    telemetry = {
        "cid": clean_cid,
        "transcript_found": tr["transcript_found"],
        "transcript_bytes": tr["transcript_bytes"],
        "conv_db_found": db_info["db_found"],
        "model": tr["model"] or db_info["model"] or "unknown",
        "planner_turns": tr["planner_turns"] or db_info["gen_calls"],
        "user_turns": tr["user_turns"] or db_info["user_msgs"],
        "checkpoints": max(tr["checkpoints"], db_info["checkpoints"]),
        "steps_count": db_info["steps_count"],
        "last_prompt_tokens": tr["last_prompt_tokens"] or db_info["last_prompt_tokens"],
        "peak_prompt_tokens": max(tr["peak_prompt_tokens"], db_info["peak_prompt_tokens"]),
        "sum_output_tokens": tr["sum_output_tokens"],
        "subagent_count": tr["subagent_count"],
        "idle_minutes": idle_min,
        "cold_cache_expired": bool(idle_min is not None and idle_min >= 50.0),
        "over_200k_tier": bool((tr["last_prompt_tokens"] or db_info["last_prompt_tokens"]) > 200_000),
        "extract_ms": 0.0,
    }

    # Build focus_files from edited files (highest frequency/most recent) + symbol reads
    edited_sorted = sorted(tr["edited_files"].items(), key=lambda x: x[1], reverse=True)
    focus_items: list[dict[str, str]] = []
    for fp, cnt in edited_sorted[:14]:
        focus_items.append({"path": fp, "note": f"edited x{cnt}"})
    for sym_spec in tr["symbol_reads"][:8]:
        if "::" in sym_spec:
            fp, sym = sym_spec.split("::", 1)
            focus_items.append({"path": fp, "symbol": sym, "note": "inspected_sym"})

    eff_repo = str(repo_root or "").strip()
    if not eff_repo:
        eff_repo = _infer_repo_root_from_paths([fp for fp, _ in edited_sorted] + list(tr["read_files"].keys()))

    # Compose crisp executive summary without waking the LLM
    sum_bits: list[str] = []
    if tr["last_user_request"]:
        sum_bits.append(f"Goal: {_clean_oneline(tr['last_user_request'], 320)}")
    if tr["last_focus"]:
        sum_bits.append(f"Last focus: {tr['last_focus']}")
    if tr["done_tasks"]:
        sum_bits.append(f"Completed milestones ({len(tr['done_tasks'])}): " + "; ".join(tr["done_tasks"][-4:]))
    summary_txt = "\n".join(sum_bits)

    extra_decisions = [f"- [planner] {note}" for note in tr["planner_notes"]]

    res = build_pcsc(
        root_cid=clean_cid,
        repo_root=eff_repo,
        summary=summary_txt,
        focus_files=focus_items,  # type: ignore[arg-type]
        negative_proofs=tr["negative_proofs"],
        open_tasks=tr["open_tasks"],
        max_tokens=max_tokens,
        max_bytes=max_bytes,
        save=save,
        source_mode="out_of_band_zero_token",
        extra_runs=tr["runs"],
        extra_decisions=extra_decisions,
        extra_artifacts=artifacts,
        telemetry=telemetry,
    )
    telemetry["extract_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    res["telemetry"] = telemetry
    res["llm_tokens_spent"] = 0
    return res


def _extract_manifest_from_input(
    handoff_id_or_text: str,
    db_path: str | Path | None = None,
) -> tuple[str, dict[str, Any] | None]:
    raw = str(handoff_id_or_text or "").strip()
    if not raw:
        return "", None
    eff_db = Path(db_path) if db_path is not None else _resolve_state_db()

    def _lookup_id_in_db(ho_id: str) -> dict[str, Any] | None:
        if not eff_db.is_file():
            return None
        con = ace_common.open_sqlite_wal(eff_db, init_wal=False)
        try:
            # Priority 1: PCSC v2 `handoff_capsules` table
            try:
                r2 = con.execute(
                    "SELECT manifest_json FROM handoff_capsules WHERE handoff_id=?",
                    (ho_id,),
                ).fetchone()
                if r2 and r2[0]:
                    obj = json.loads(r2[0])
                    if isinstance(obj, dict):
                        return obj
            except sqlite3.OperationalError:
                pass
            # Priority 2: legacy `handoffs` table
            try:
                row = con.execute(
                    "SELECT summary_md, stats_json FROM handoffs WHERE handoff_id=?",
                    (ho_id,),
                ).fetchone()
                if row:
                    summary_md, stats_json = str(row[0] or ""), str(row[1] or "{}")
                    try:
                        st = json.loads(stats_json)
                        if isinstance(st, dict) and isinstance(st.get("manifest"), dict):
                            return st["manifest"]
                    except Exception:
                        pass
                    m = _MANIFEST_FENCE_RE.search(summary_md)
                    if m:
                        return json.loads(m.group(1))
            except sqlite3.OperationalError:
                pass
        finally:
            con.close()
        return None

    # Case 1: Handoff ID lookup (HO-... or HO2-...)
    if (raw.startswith("HO-") or raw.startswith("HO2-")) and "\n" not in raw and len(raw) <= 48:
        return raw, _lookup_id_in_db(raw)

    # Case 2: Raw JSON string
    if raw.startswith("{") and raw.endswith("}"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return str(obj.get("handoff_id") or "inline"), obj
        except Exception:
            pass

    # Case 3: PCSC v2 Markdown trailer tag -> look up in SQLite handoff_capsules
    m2 = _PCSC2_TAG_RE.search(raw)
    if m2:
        hid = m2.group(1)
        found = _lookup_id_in_db(hid)
        if found is not None:
            return hid, found

    # Case 4: Legacy PCSC v1 Markdown text with fenced JSON manifest
    m = _MANIFEST_FENCE_RE.search(raw)
    if m:
        try:
            obj = json.loads(m.group(1))
            return str(obj.get("handoff_id") or "inline"), obj
        except Exception:
            pass
    return "inline", None


def verify_pcsc(
    handoff_id_or_text: str,
    repo_root: str = "",
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Re-verify all per-symbol body_sha256 (with body_sha1 legacy fallback), file mtime/size, and Git HEAD anchors (<15 ms)."""
    t0 = time.perf_counter()
    ho_id, manifest = _extract_manifest_from_input(handoff_id_or_text, db_path=db_path)
    if manifest is None:
        return {
            "ok": False,
            "error": f"PCSC manifest not found for '{str(handoff_id_or_text)[:48]}'",
            "handoff_id": ho_id,
            "total": 0,
            "fresh": 0,
            "stale": 0,
            "missing": 0,
            "unknown": 0,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "results": [],
        }

    eff_repo = str(repo_root or manifest.get("repo_root") or "").strip()
    rec_head = str(manifest.get("git_head") or "")
    if manifest.get("verified_at_ns") is not None:
        try:
            recorded_at_ns = int(manifest["verified_at_ns"])
        except (TypeError, ValueError):
            recorded_at_ns = 0
    else:
        verified_at = float(manifest.get("verified_at") or 0.0)
        recorded_at_ns = int(verified_at * 1e9) if verified_at > 0 else 0

    is_git, _, cur_head = _read_git_head_fast(eff_repo) if eff_repo else (False, "", "")
    git_changed = bool(rec_head and cur_head and rec_head != cur_head)

    eff_state_db = Path(db_path) if db_path is not None else _resolve_state_db()
    mutations: dict[str, int] = {}
    if eff_state_db.is_file():
        con = ace_common.open_sqlite_wal(eff_state_db, init_wal=False)
        try:
            mutations = _load_mutations_map(con)
        finally:
            con.close()

    anchors_in = [dict(a) for a in (manifest.get("anchors") or []) if isinstance(a, dict)]
    ver = _verify_anchor_list(anchors_in, eff_repo, mutations=mutations, recorded_at_ns=recorded_at_ns)
    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    unk_cnt = int(ver.get("unknown") or 0)

    return {
        "ok": (ver["stale"] == 0 and ver["missing"] == 0 and unk_cnt == 0),
        "handoff_id": ho_id or str(manifest.get("handoff_id") or ""),
        "repo_root": eff_repo,
        "verified_at_ns": recorded_at_ns,
        "git_head_recorded": rec_head,
        "git_head_current": cur_head if is_git else "",
        "git_head_changed": git_changed,
        "total": ver["total"],
        "fresh": ver["fresh"],
        "stale": ver["stale"],
        "missing": ver["missing"],
        "unknown": unk_cnt,
        "elapsed_ms": total_ms,
        "results": ver["results"],
    }


def format_verify_report(ver: dict[str, Any]) -> str:
    """Format a compact human/LLM-readable verification report."""
    if ver.get("error"):
        return f"PCSC VERIFY ERROR: {ver['error']}"
    unk = int(ver.get("unknown") or 0)
    if ver["ok"]:
        status = "PASS (ALL FRESH)"
    elif ver["stale"] == 0 and ver["missing"] == 0 and unk > 0:
        status = f"UNVERIFIED ({unk} unknown)"
    else:
        unk_s = f", {unk} unknown" if unk else ""
        status = f"DRIFT ({ver['stale']} stale, {ver['missing']} missing{unk_s})"
    git_note = ""
    if ver.get("git_head_recorded"):
        gchg = " CHANGED!" if ver.get("git_head_changed") else " unchanged"
        git_note = f" | git HEAD {ver['git_head_recorded']}->{ver.get('git_head_current') or '-'}{gchg}"
    lines = [
        f"PCSC VERIFY {ver['handoff_id']}: {status} "
        f"({ver['fresh']}/{ver['total']} fresh, {ver['elapsed_ms']:.2f} ms{git_note})"
    ]
    for r in ver.get("results") or []:
        loc = r["path"] + (f":{r['line']}" if r.get("line") else "") + (f"::{r['symbol']}" if r.get("symbol") else "")
        rsn = f" ({r['reason']})" if r.get("reason") else ""
        lines.append(f"  [{r['status']}] {loc}{rsn}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="AntiLimity v0.1.4 PCSC v2.3 Proof-Carrying State Capsule CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ext = sub.add_parser("extract", help="Zero-token out-of-band PCSC extraction from a conversation ID")
    p_ext.add_argument("cid", help="Antigravity conversation ID (UUID)")
    p_ext.add_argument("--repo", default="", help="Optional repo root override")
    p_ext.add_argument("--max-tokens", type=int, default=3200, help="Target token budget (default 3200)")
    p_ext.add_argument("--no-save", action="store_true", help="Do not persist into ace_state.db:handoffs")
    p_ext.add_argument("--json", action="store_true", help="Emit JSON result instead of Markdown")

    p_ver = sub.add_parser("verify", help="Pre-flight verify a PCSC handoff ID or Markdown file (<15 ms)")
    p_ver.add_argument("target", help="Handoff ID (HO-...) or path to PCSC .md file")
    p_ver.add_argument("--repo", default="", help="Optional repo root override")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON result")

    p_bld = sub.add_parser("build", help="Build live PCSC v2.3 capsule from ace_state.db")
    p_bld.add_argument("root_cid", help="Root conversation ID")
    p_bld.add_argument("--repo", default="", help="Repo root path")
    p_bld.add_argument("--summary", default="", help="Executive summary")
    p_bld.add_argument("--focus", action="append", default=[], help="Focus anchor (path or path::symbol)")
    p_bld.add_argument("--max-tokens", type=int, default=3200)
    p_bld.add_argument("--no-save", action="store_true")
    p_bld.add_argument("--json", action="store_true")

    ns = ap.parse_args(argv)
    if ns.cmd == "extract":
        res = extract_out_of_band(ns.cid, repo_root=ns.repo, max_tokens=ns.max_tokens, save=not ns.no_save)
        if ns.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res["summary_md"])
            print(
                f"\n[PCSC extracted: id={res['handoff_id']} saved={res['saved']} "
                f"chars={res['chars']} bytes={res['utf8_bytes']} est_tok={res['est_tokens']} "
                f"verify={res['verification']['elapsed_ms']}ms llm_tokens_spent=0]",
                file=sys.stderr,
            )
        return 0

    if ns.cmd == "verify":
        target = ns.target
        if os.path.isfile(target):
            target = Path(target).read_text(encoding="utf-8", errors="replace")
        ver = verify_pcsc(target, repo_root=ns.repo)
        if ns.json:
            print(json.dumps(ver, ensure_ascii=False, indent=2))
        else:
            print(format_verify_report(ver))
        return 0 if ver.get("ok") else 1

    if ns.cmd == "build":
        res = build_pcsc(
            root_cid=ns.root_cid,
            repo_root=ns.repo,
            summary=ns.summary,
            focus_files=ns.focus or None,
            max_tokens=ns.max_tokens,
            save=not ns.no_save,
        )
        if ns.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res["summary_md"])
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
